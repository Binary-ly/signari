package controller

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"signari.dev/operator/internal/admin"
)

// Fail a real write only after the dry run. Simulate both a transient
// rejection and an error that quotes the submitted data.
type refuseOutput struct {
	client.Client
	conflicts, attempts int
	refuse              bool
}

func (c *refuseOutput) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	options := (&client.CreateOptions{}).ApplyOptions(opts)
	if s, ok := obj.(*corev1.Secret); ok && len(options.DryRun) == 0 {
		c.attempts++
		if c.conflicts > 0 {
			c.conflicts--
			return apierrors.NewConflict(corev1.Resource("secrets"), s.Name, errors.New("retry this write"))
		}
		if c.refuse {
			return errors.New("rejected data " + string(s.Data["scim_source.hr"]))
		}
	}
	return c.Client.Create(ctx, obj, opts...)
}

func TestFailedDeliverySurvivesAnEmptyPlan(t *testing.T) {
	r, c, engine := setup(t, resource("version: 1"), tokenSecret())
	controller := &refuseOutput{Client: c, refuse: true}
	r.Client = controller
	engine.minted = []admin.Minted{{Kind: "scim_source", Name: "hr", Secret: "test-one-time-value"}}
	for i := 0; i < 2; i++ {
		reconcileOnce(t, r)
		sc := current(t, c)
		ready := meta.FindStatusCondition(sc.Status.Conditions, readyType)
		if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "MintedNotKept" ||
			!slices.Equal(sc.Status.PendingSecretKeys, []string{"scim_source.hr"}) {
			t.Fatalf("lost credential was not reported on pass %d", i)
		}
		raw, _ := json.Marshal(sc.Status)
		if strings.Contains(string(raw), engine.minted[0].Secret) {
			t.Fatal("the storage error exposed the one-time value")
		}
	}
	if engine.version != 8 || controller.attempts != 1 {
		t.Fatal("a retry issued another credential")
	}

	// Recovery requires the key to be restored on the right owner.
	sc := current(t, c)
	s, create, err := r.output(t.Context(), sc)
	if err != nil || !create {
		t.Fatal("expected missing output")
	}
	s.Data = map[string][]byte{"scim_source.hr": []byte("rotated")}
	if err := c.Create(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	reconcileOnce(t, r)
	sc = current(t, c)
	if len(sc.Status.PendingSecretKeys) != 0 || sc.Status.MintedSecret != s.Name ||
		!meta.IsStatusConditionTrue(sc.Status.Conditions, readyType) {
		t.Error("the operator did not recognise the restored key")
	}
}

func TestTransientSecretWriteRetriesStorageOnly(t *testing.T) {
	r, c, engine := setup(t, resource("version: 1"), tokenSecret())
	controller := &refuseOutput{Client: c, conflicts: 1}
	r.Client = controller
	engine.minted = []admin.Minted{{Kind: "outpost", Name: "lobby", Secret: "test-credential"}}
	reconcileOnce(t, r)
	sc := current(t, c)
	if controller.attempts != 2 || engine.version != 8 || len(engine.requests) != 2 ||
		!meta.IsStatusConditionTrue(sc.Status.Conditions, readyType) || len(sc.Status.PendingSecretKeys) > 0 {
		t.Fatal("expected two storage attempts and just one apply")
	}
}

func TestUnsafeOutputStopsBeforeIssuance(t *testing.T) {
	for _, example := range []string{"unowned", "previous owner", "immutable", "existing key", "colliding names", "input alias", "long key"} {
		t.Run(example, func(t *testing.T) {
			sc := resource("version: 1")
			m := admin.Minted{Kind: "provider", Name: "risk hook", Secret: "test"}
			r, c, engine := setup(t, sc, tokenSecret())
			engine.minted = []admin.Minted{m}
			s, _, err := r.output(t.Context(), sc)
			if err != nil {
				t.Fatal(err)
			}
			switch example {
			case "unowned":
				s.OwnerReferences = nil
			case "previous owner":
				s.OwnerReferences[0].UID = "earlier"
			case "immutable":
				s.Immutable = new(true)
			case "existing key":
				s.Data = map[string][]byte{"provider.risk-hook": []byte("existing")}
			case "colliding names":
				engine.minted = append(engine.minted, admin.Minted{Kind: "provider", Name: "risk-hook", Secret: "other"})
			case "long key":
				engine.minted[0].Name = strings.Repeat("a", 256)
			case "input alias":
				s.Data = map[string][]byte{"token": []byte("test")}
				held := current(t, c)
				held.Spec.TokenSecretRef.Name = s.Name
				if err := c.Update(t.Context(), held); err != nil {
					t.Fatal(err)
				}
			}
			if err := c.Create(t.Context(), s); err != nil {
				t.Fatal(err)
			}
			reconcileOnce(t, r)
			ready := meta.FindStatusCondition(current(t, c).Status.Conditions, readyType)
			if len(engine.requests) != 1 || !engine.requests[0].dryRun || ready == nil ||
				ready.Reason != "OutputUnavailable" || ready.Status != metav1.ConditionFalse {
				t.Fatal("expected a refusal before any real apply")
			}
		})
	}
}

func TestInterruptedDeliveryRestartsOnlyAnUncommittedChange(t *testing.T) {
	for _, committed := range []bool{false, true} {
		sc := resource("version: 1")
		sc.Status.PendingSecretKeys = []string{"event_subscription.ops"}
		r, c, engine := setup(t, sc, tokenSecret())
		engine.minted = []admin.Minted{{Kind: "event_subscription", Name: "ops", Secret: "test"}}
		if committed {
			engine.held = sc.Spec.Document
		}
		reconcileOnce(t, r)
		ready := meta.FindStatusCondition(current(t, c).Status.Conditions, readyType)
		if committed {
			if ready == nil || ready.Reason != "MintedNotKept" || engine.version != 7 {
				t.Error("lost the interrupted credential")
			}
		} else if ready == nil || ready.Reason != "Applied" || engine.version != 8 {
			t.Error("an uncommitted create could not be retried")
		}
	}
}

type refuseApply struct{ admin.Client }

func (f refuseApply) Apply(context.Context, string, string, bool, int64) (*admin.Result, error) {
	return nil, &admin.Error{Status: 403, Code: "insufficient_scope"}
}

func TestDefiniteRefusalClearsPendingKeys(t *testing.T) {
	r, c, engine := setup(t, resource("version: 1"), tokenSecret())
	engine.minted = []admin.Minted{{Kind: "outpost", Name: "lobby", Secret: "unissued"}}
	r.NewAdmin = func(endpoint, token string, ca []byte) (admin.Client, error) {
		api, err := admin.New(endpoint, token, ca)
		return refuseApply{api}, err
	}
	reconcileOnce(t, r)
	sc := current(t, c)
	ready := meta.FindStatusCondition(sc.Status.Conditions, readyType)
	if len(sc.Status.PendingSecretKeys) > 0 || ready == nil || ready.Reason != "ApplyFailed" || engine.version != 7 {
		t.Fatal("a refused apply left a pending credential")
	}
}
