package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/sordado123/vulnetic/internal/runstate"
)

// Startup runs before the single application process accepts work. During a
// request only pass the ID of a run already observed without a live owner.
func (d *DB) InterruptOrphanChatRuns(convID int64, runID string) error {
	if !d.hasAccount || d.accountID <= 0 || ((convID == 0) != (runID == "")) {
		return sql.ErrNoRows
	}
	_, err := d.Exec(`UPDATE execution_runs r SET payload=payload || jsonb_build_object(
		'status','interrupted','phase','finished','code','service_restart',
		'last_phase',payload->>'phase','last_activity_at',updated_at,'detected_at',now(),
		'previous_status',payload->>'status',
		'message','Execution interrupted. Last recorded phase: ' || coalesce(payload->>'phase','unknown') || '.',
		'recovery','Review the last recorded activity before continuing.')
		WHERE account_id=$1 AND conversation_id IS NOT NULL AND payload->>'status'='running'
		AND ($2::bigint=0 OR (conversation_id=$2 AND id=$3))
		AND EXISTS(SELECT 1 FROM conversations c WHERE c.id=r.conversation_id AND c.account_id=$1)`, d.accountID, convID, runID)
	return err
}

// Chat input requests follow the same latest-user-or-question rule as the
// notification inbox. Legacy runs can be linked only to a unique question.
func (d *DB) ReconcileChatQuestions(convID int64) error {
	if !d.hasAccount || d.accountID <= 0 {
		return sql.ErrNoRows
	}
	_, err := d.Exec(`WITH questions AS (
		SELECT r.id,r.conversation_id,coalesce((r.payload->>'operator_question_seq')::bigint,
			(SELECT CASE WHEN count(*)=1 THEN min(a.id) END FROM conversation_activities a
			WHERE a.conversation_id=c.id AND a.kind='operator_request' AND a.created_at BETWEEN
			(r.payload->>'started_at')::timestamptz AND (r.payload->>'finished_at')::timestamptz)) AS seq,
			(SELECT a.id FROM conversation_activities a WHERE a.conversation_id=c.id
			AND a.kind IN ('user','operator_request') ORDER BY a.id DESC LIMIT 1) AS latest
		FROM execution_runs r JOIN conversations c ON c.id=r.conversation_id AND c.account_id=r.account_id
		WHERE r.account_id=$1 AND ($2::bigint=0 OR c.id=$2) AND r.payload->>'status'='waiting_operator'
	) UPDATE execution_runs r SET payload=r.payload || jsonb_strip_nulls(jsonb_build_object(
		'operator_question_seq',q.seq,'previous_status','waiting_operator',
		'phase',CASE WHEN q.seq=q.latest THEN 'waiting_operator' ELSE 'finished' END,
		'status',CASE WHEN q.seq=q.latest THEN 'waiting_operator' ELSE 'interrupted' END,
		'code',CASE WHEN q.seq=q.latest THEN 'waiting_operator' WHEN q.seq IS NULL THEN 'question_unverified' ELSE 'question_closed' END,
		'message',CASE WHEN q.seq=q.latest THEN 'Waiting for operator input.' WHEN q.seq IS NULL THEN 'Historical wait could not be linked to a question.' ELSE 'This run ended after asking a question. The question is closed.' END,
		'recovery',CASE WHEN q.seq=q.latest THEN 'Open the pending question in this chat.' ELSE '' END))
		FROM questions q WHERE r.account_id=$1 AND r.id=q.id AND r.conversation_id=q.conversation_id
		AND r.payload->>'status'='waiting_operator' AND (q.seq IS NULL OR q.seq IS DISTINCT FROM q.latest
		OR r.payload->>'phase' IS DISTINCT FROM 'waiting_operator' OR NOT (r.payload ? 'operator_question_seq'))`, d.accountID, convID)
	return err
}

func (d *DB) SaveExecutionRun(accountID int64, s runstate.Snapshot) error {
	if accountID <= 0 || (d.hasAccount && d.accountID != accountID) {
		return sql.ErrNoRows
	}
	d = d.ForAccount(accountID)
	if s.ID == "" {
		return errors.New("execution id required")
	}
	payload, err := json.Marshal(s)
	if err != nil {
		return err
	}
	res, err := d.Exec(`INSERT INTO execution_runs(id,account_id,task_id,conversation_id,payload) SELECT $1,$2,NULLIF($3,0),NULLIF($4,0),$5 WHERE ($3::bigint=0 OR EXISTS(SELECT 1 FROM tasks t WHERE t.id=$3 AND t.account_id=$2 AND t.deleted_at IS NULL)) AND ($4::bigint=0 OR EXISTS(SELECT 1 FROM conversations c WHERE c.id=$4 AND c.account_id=$2)) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload,updated_at=now() WHERE execution_runs.account_id=excluded.account_id`, s.ID, accountID, s.TaskID, s.ConversationID, string(payload))
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n != 1 {
		return sql.ErrNoRows
	}
	return err
}
func (d *DB) ExecutionRuns(accountID, taskID, convID int64) ([]runstate.Snapshot, error) {
	if accountID <= 0 || (d.hasAccount && d.accountID != accountID) {
		return nil, sql.ErrNoRows
	}
	d = d.ForAccount(accountID)
	rows, err := d.Query(`SELECT payload FROM execution_runs WHERE account_id=$1 AND (($2::bigint>0 AND task_id=$2) OR ($3::bigint>0 AND conversation_id=$3)) ORDER BY updated_at DESC LIMIT 50`, accountID, taskID, convID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []runstate.Snapshot{}
	for rows.Next() {
		var b []byte
		var s runstate.Snapshot
		if err = rows.Scan(&b); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(b, &s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
