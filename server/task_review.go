package server

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/agent"
)

// pauseTaskForSuspiciousContent is the guard's onUntrusted callback: when content
// scanning flags a task as having consumed suspicious (lure-like) content, the
// task is paused immediately and waits for a human review decision. The review
// approval path (POST /api/tasks/{id}/review {"decision":"approve"}) clears the
// taint and resumes the task.
func (s *Server) pauseTaskForSuspiciousContent(taskID, reason string) {
	t, ok := s.m.Task(taskID)
	if !ok || t == nil {
		return
	}
	log.Printf("[guard] task #%s 检测到可疑内容，暂停等待人工复核: %s", taskID, reason)
	cause := agent.Causef("untrusted_content", "检测到可疑内容，任务已暂停等待人工审核", "%s", reason)
	if _, err := s.applyTaskControlWithCause(t, "pause", cause); err != nil {
		// Already paused (e.g. the operator paused first) or the task is terminal:
		// leave the persisted state alone; the taint flag still blocks tool calls.
		log.Printf("[guard] task #%s 自动暂停失败（可能已暂停/终态）: %v", taskID, err)
	}
}

// getTaskReview reports whether a task is waiting for a content-review decision.
func (s *Server) getTaskReview(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	tainted, reason := false, ""
	if t.Guard != nil {
		tainted, reason = t.Guard.Tainted()
	}
	lifecycle := t.lifecycleSnapshot()
	writeJSON(w, 200, map[string]any{
		"task_id": t.ID,
		"pending": tainted,
		"reason":  reason,
		"paused":  lifecycle.Paused,
		"status":  lifecycle.Status,
	})
}

// decideTaskReview handles the human-review decision for a paused task.
//   - approve: lift the taint and resume the task (paused → running/queued)
//   - reject:  keep the task paused and leave the taint in place
func (s *Server) decideTaskReview(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	var body struct {
		Decision string `json:"decision"`
		Note     string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	decision := strings.ToLower(strings.TrimSpace(body.Decision))
	if decision != "approve" && decision != "reject" {
		writeErr(w, 400, "decision must be approve|reject")
		return
	}
	if decision == "reject" {
		lifecycle := t.lifecycleSnapshot()
		log.Printf("[guard] task #%s 人工复核拒绝（保持暂停）: %s", t.ID, body.Note)
		writeJSON(w, 200, map[string]any{
			"task_id": t.ID, "decision": "reject", "status": lifecycle.Status, "paused": lifecycle.Paused,
		})
		return
	}

	// Approve: clear the taint first so the resumed worker's next tool call is
	// no longer blocked, then resume a paused task through the normal admission
	// path (which keeps concurrency limits and the deadline coordinator intact).
	if t.Guard != nil {
		t.Guard.ClearTaint()
	}
	lifecycle := t.lifecycleSnapshot()
	if isTerminalStatus(lifecycle.Status) {
		writeErr(w, 409, "终态任务不能执行继续")
		return
	}
	if lifecycle.Paused || s.engine.IsPaused(t.ID) {
		res, err := s.applyTaskControl(t, "resume")
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		log.Printf("[guard] task #%s 人工复核通过，已恢复运行: %s", t.ID, body.Note)
		writeJSON(w, 200, map[string]any{
			"task_id": t.ID, "decision": "approve", "status": res.Status, "paused": false, "queued": res.Queued,
		})
		return
	}
	log.Printf("[guard] task #%s 人工复核通过（未处于暂停状态）: %s", t.ID, body.Note)
	writeJSON(w, 200, map[string]any{"task_id": t.ID, "decision": "approve", "status": lifecycle.Status, "paused": false})
}
