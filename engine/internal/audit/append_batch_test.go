package audit

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestQueueAppendNoFanOutChainIntegrityAndFallback(t *testing.T) {
	inRollback(t, func(tx pgx.Tx) {
		ctx := context.Background()

		// Non-canonical UUID (uppercase) must cleanly decline local canonicalisation.
		bDecline := &pgx.Batch{}
		if _, _, ok := QueueAppendNoFanOut(ctx, bDecline, Event{
			Type:          EventLoginSucceeded,
			CorrelationID: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
			Detail:        map[string]any{"acr": "1"},
		}); ok {
			t.Fatal("QueueAppendNoFanOut accepted uppercase non-canonical UUID")
		}
		if bDecline.Len() != 0 {
			t.Fatalf("declined QueueAppendNoFanOut queued %d statements, want 0", bDecline.Len())
		}

		// Non-simple detail value (float64) must cleanly decline local canonicalisation.
		if _, _, ok := QueueAppendNoFanOut(ctx, bDecline, Event{
			Type:   EventLoginSucceeded,
			Detail: map[string]any{"score": 1.25},
		}); ok {
			t.Fatal("QueueAppendNoFanOut accepted float64 detail value")
		}

		// Mix Write and QueueAppendNoFanOut in the same chain and verify integrity.
		if err := Write(ctx, tx, Event{
			Type:   EventLoginSucceeded,
			Detail: map[string]any{"acr": "1", "amr": []string{"pwd"}},
		}); err != nil {
			t.Fatalf("Write 1: %v", err)
		}

		b := &pgx.Batch{}
		res, ev, ok := QueueAppendNoFanOut(ctx, b, Event{
			Type:          EventLoginSucceeded,
			CorrelationID: "11111111-2222-3333-4444-555555555555",
			Detail:        map[string]any{"amr": []string{"pwd"}, "acr": "1"},
		})
		if !ok {
			t.Fatal("QueueAppendNoFanOut declined valid canonical login event")
		}
		if err := tx.SendBatch(ctx, b).Close(); err != nil {
			t.Fatalf("SendBatch: %v", err)
		}
		if err := res(); err != nil {
			t.Fatalf("res(): %v", err)
		}
		if ev.Type != EventLoginSucceeded || ev.Retention != RetentionSecurity || ev.OccurredAt.IsZero() {
			t.Fatalf("unexpected prepared event: %+v", ev)
		}

		if err := Write(ctx, tx, Event{
			Type:   EventLoginFailed,
			Detail: map[string]any{"reason": "after_queued"},
		}); err != nil {
			t.Fatalf("Write 2: %v", err)
		}

		brokenAt, checked, err := Verify(ctx, tx)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if brokenAt != 0 || checked < 3 {
			t.Fatalf("chain verification failed: brokenAt=%d checked=%d", brokenAt, checked)
		}
	})
}
