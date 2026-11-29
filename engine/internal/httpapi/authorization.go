package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"signari.dev/engine/internal/authzen"
	"signari.dev/engine/internal/provider"
	"signari.dev/engine/internal/safedial"
	"signari.dev/engine/internal/store"
)

// The OpenID AuthZEN Authorization API 1.0 endpoints.
//
//	POST /access/v1/evaluation
//	POST /access/v1/evaluations
//	POST /access/v1/search/subject
//	POST /access/v1/search/resource
//	POST /access/v1/search/action
//
// # A denial is 200
//
// {"decision": false} with a 200. NOT 403. The HTTP status says whether the
// request was processed; the body says what the answer was. A PDP that returns
// 403 for "no" is indistinguishable from one refusing to talk to the caller at
// all, and a client cannot tell an authorization decision from its own
// credentials having expired -- so it retries, or worse, treats the failure as
// a transport error and falls back to allowing.
//
// # Why the caller is not asked about the subject
//
// A standalone PDP is told about the subject by the application, because it has
// no other source. This one reads groups, factors and posture from the session
// it issued. An application cannot inflate them, because it is not asked -- and
// that is the difference between a decision about a person and a decision about
// a claim.

// handleAuthzEvaluate answers one question.
func (s *Server) handleAuthzEvaluate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	orgID, ok := s.authzCaller(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		authzError(w, http.StatusBadRequest, "the request body could not be read")
		return
	}
	var req authzen.Request
	if err := authzen.Decode(body, &req); err != nil {
		authzError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := req.Validate(); err != nil {
		// 400, not a denial. "No" and "that question was malformed" are
		// different answers, and a PDP that returns false for both teaches
		// callers that a denial might just mean they sent the wrong shape.
		authzError(w, http.StatusBadRequest, err.Error())
		return
	}

	e := s.newEvaluation(orgID)
	resp, err := e.decide(ctx, req)
	if err != nil {
		s.log.ErrorContext(ctx, "evaluating an authorization request", "err", err,
			"correlation_id", correlationID(ctx))
		authzError(w, http.StatusInternalServerError, "the decision could not be made")
		return
	}
	e.note(ctx, req, resp)
	echoRequestID(w, r)
	writeJSONResponse(w, http.StatusOK, resp)
}

// handleAuthzEvaluations answers a batch.
func (s *Server) handleAuthzEvaluations(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	orgID, ok := s.authzCaller(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		authzError(w, http.StatusBadRequest, "the request body could not be read")
		return
	}
	var batch authzen.Evaluations
	if err := authzen.Decode(body, &batch); err != nil {
		authzError(w, http.StatusBadRequest, err.Error())
		return
	}
	e := s.newEvaluation(orgID)
	if len(batch.Evaluations) == 0 {
		single := authzen.Request{}.Merge(batch)
		if err := single.Validate(); err != nil {
			authzError(w, http.StatusBadRequest, err.Error())
			return
		}
		resp, derr := e.decide(ctx, single)
		if derr != nil {
			s.log.ErrorContext(ctx, "evaluating a defaults-only evaluations request", "err", derr,
				"correlation_id", correlationID(ctx))
			authzError(w, http.StatusInternalServerError, "the decision could not be made")
			return
		}
		e.note(ctx, single, resp)
		echoRequestID(w, r)
		writeJSONResponse(w, http.StatusOK, resp)
		return
	}
	// Bounded. An unbounded batch is a way to make one request cost a thousand
	// database round trips, which is a denial of service with a JSON array in
	// front of it.
	const maxBatch = 256
	if len(batch.Evaluations) > maxBatch {
		authzError(w, http.StatusBadRequest,
			"a batch may contain at most 256 evaluations")
		return
	}

	semantic := authzen.ExecuteAll
	if batch.Options != nil && batch.Options.Semantic != "" {
		switch batch.Options.Semantic {
		case authzen.ExecuteAll, authzen.DenyOnFirstDeny, authzen.PermitOnFirstPermit:
			semantic = batch.Options.Semantic
		default:
			authzError(w, http.StatusBadRequest,
				"evaluations_semantic must be execute_all, deny_on_first_deny "+
					"or permit_on_first_permit")
			return
		}
	}

	// One read of the relations for the batch. A failure here is each entry's to
	// answer: with nothing read ahead they go to the database themselves.
	entries := make([]authzen.Request, len(batch.Evaluations))
	answerable := make([]authzen.Request, 0, len(entries))
	for i, entry := range batch.Evaluations {
		entries[i] = entry.Merge(batch)
		if entries[i].Validate() == nil {
			answerable = append(answerable, entries[i])
		}
	}
	if err := e.readAhead(ctx, answerable); err != nil {
		s.log.ErrorContext(ctx, "reading a batch's relations", "err", err, "correlation_id", correlationID(ctx))
	}
	if err := e.settleUnreached(ctx, answerable); err != nil {
		s.log.ErrorContext(ctx, "settling a batch's unreached relations", "err", err,
			"correlation_id", correlationID(ctx))
	}

	out := make([]authzen.Response, 0, len(batch.Evaluations))
	for _, merged := range entries {
		var resp authzen.Response
		switch err := merged.Validate(); {
		case err != nil:
			// One malformed entry does not fail the batch: the others are
			// answerable, and refusing all of them hides which one was wrong.
			resp = authzen.Response{
				Decision: false,
				Context:  authzen.Reasons(err.Error(), "The request could not be evaluated."),
			}
		default:
			decided, derr := e.decide(ctx, merged)
			if derr != nil {
				s.log.ErrorContext(ctx, "evaluating a batch entry", "err", derr,
					"correlation_id", correlationID(ctx))
				resp = authzen.Response{
					Decision: false,
					Context: authzen.Reasons("the decision could not be made",
						"The request could not be evaluated."),
				}
			} else {
				resp = decided
				e.note(ctx, merged, resp)
			}
		}

		out = append(out, resp)

		// Short-circuit AFTER appending, so the entry that decided the batch is
		// in the response. Stopping before it would return a list whose last
		// answer is missing -- the one the caller most needs.
		//
		// Reached on EVERY path, including a malformed entry and a failed
		// decision. Section 7.1.2.1 defines deny_on_first_deny as "Deny on first
		// denial (or failure)... with any denial (error, or `"decision": false`)
		// short-circuiting the evaluations call".
		//
		// Both failure branches used to `continue`, which skipped this check. A
		// PEP using deny_on_first_deny to express `&&` -- check A, then B, then
		// C, stop at the first no -- had an errored A silently answered `false`
		// and B and C evaluated anyway. The array it got back did not mean what
		// the semantic promised.
		if semantic == authzen.DenyOnFirstDeny && !resp.Decision {
			out[len(out)-1].Context = markShortCircuit(resp.Context,
				string(authzen.DenyOnFirstDeny))
			break
		}
		if semantic == authzen.PermitOnFirstPermit && resp.Decision {
			break
		}
	}
	echoRequestID(w, r)
	writeJSONResponse(w, http.StatusOK, authzen.EvaluationsResponse{Evaluations: out})
}

func markShortCircuit(ctx map[string]any, semantic string) map[string]any {
	if ctx == nil {
		ctx = map[string]any{}
	}
	ctx["reason"] = semantic
	return ctx
}

// decide answers one question that is the whole of its request.
func (s *Server) decide(ctx context.Context, orgID string, req authzen.Request) (
	authzen.Response, error) {
	return s.newEvaluation(orgID).decide(ctx, req)
}

// evaluation is one request's run of decisions. A batch asks one model about the
// same few people, and asking the database afresh for each entry cost six
// statements an entry, about 1,500 for the largest batch, so what the first
// question reads answers the rest. It lives and dies with the request: a relation
// revoked is refused on the next one, because nothing is kept between them
// (ADR-007).
type evaluation struct {
	s     *Server
	orgID string

	modelRead bool
	model     *authzen.Model
	subjects  map[[2]string]*evaluatedSubject

	providerRead bool
	providers    []*provider.Provider

	// tuples is what readAhead found, and nil until it has run.
	tuples map[store.Tuple]bool
	// sets are the objects it found a subject set on, as type and id.
	sets map[[2]string]bool
	// walked is what this request's walks have settled, so the questions of a batch
	// or a search that meet the same folders walk them once (E.17).
	walked *store.WalkMemo
}

// evaluatedSubject is what our records say about a subject, by the id it was
// asked about and the session named.
type evaluatedSubject struct {
	userID string
	facts  authzen.Facts
}

func (s *Server) newEvaluation(orgID string) *evaluation {
	return &evaluation{s: s, orgID: orgID, subjects: map[[2]string]*evaluatedSubject{}, walked: store.NewWalkMemo()}
}

func (e *evaluation) loadModel(ctx context.Context) (*authzen.Model, error) {
	if e.modelRead {
		return e.model, nil
	}
	model, err := store.LoadModel(ctx, e.s.db, e.orgID)
	if err != nil {
		return nil, err
	}
	e.model, e.modelRead = model, true
	return model, nil
}

// subject reads the facts from OUR records, never from the request body.
func (e *evaluation) subject(ctx context.Context, id, sid string) (*evaluatedSubject, error) {
	key := [2]string{id, sid}
	if known, ok := e.subjects[key]; ok {
		return known, nil
	}
	userID, err := store.ResolveSubject(ctx, e.s.db, e.orgID, id)
	if err != nil {
		return nil, err
	}
	found := &evaluatedSubject{userID: userID}
	if userID != "" {
		if found.facts, err = store.SubjectFacts(ctx, e.s.db, e.orgID, userID, sid); err != nil {
			return nil, err
		}
	}
	e.subjects[key] = found
	return found, nil
}

// readAhead reads, in one statement, every relation these questions could turn
// on. Those it cannot place go unanswered here and decide asks for them itself.
func (e *evaluation) readAhead(ctx context.Context, reqs []authzen.Request) error {
	model, err := e.loadModel(ctx)
	if err != nil || model == nil {
		return err
	}
	var subjects, objects [][2]string
	var relations []string
	for _, req := range reqs {
		wanted, defined := model.RelationsFor(req.Resource.Type, req.Action.Name)
		if !defined {
			continue
		}
		who, err := e.subject(ctx, req.Subject.ID, sessionFromContext(req.Context))
		if err != nil {
			return err
		}
		subjects = append(subjects, [2]string{req.Subject.Type, req.Subject.ID})
		if who.userID != "" {
			subjects = append(subjects, [2]string{req.Subject.Type, who.userID})
		}
		for _, g := range who.facts.Groups {
			subjects = append(subjects, [2]string{"group", g})
		}
		objects = append(objects, [2]string{req.Resource.Type, req.Resource.ID})
		relations = append(relations, wanted...)
	}
	if e.tuples, err = store.TuplesAmong(ctx, e.s.db, e.orgID, subjects, objects, relations); err != nil {
		return err
	}
	e.sets = map[[2]string]bool{}
	for t := range e.tuples {
		if strings.Contains(t.SubjectID, "#") {
			e.sets[[2]string{t.ObjectType, t.ObjectID}] = true
		}
	}
	return nil
}

// walkSubjects is who a walk looks for: the subject as given, as the person it
// resolved to, and as each of their groups. decide and settleUnreached share it, since
// what one settles answers the other only for the same set.
func walkSubjects(req authzen.Request, userID string, groups []string) [][2]string {
	subjects := [][2]string{{req.Subject.Type, req.Subject.ID}}
	if userID != "" {
		subjects = append(subjects, [2]string{req.Subject.Type, userID})
	}
	for _, g := range groups {
		subjects = append(subjects, [2]string{"group", g})
	}
	return subjects
}

// settleUnreached takes the first step of the walks the read ahead left to decide, for
// all of them at once (store.SettleUnreached), so that a question with nothing behind it
// needs no statement of its own when decide walks it (E.17). Only the questions decide
// would walk: not held from what was read ahead, and walking. A failure leaves each to
// walk as before.
func (e *evaluation) settleUnreached(ctx context.Context, reqs []authzen.Request) error {
	if e.tuples == nil {
		return nil
	}
	model, err := e.loadModel(ctx)
	if err != nil || model == nil {
		return err
	}
	type group struct {
		subjects [][2]string
		roots    []store.WalkRoot
	}
	groups := map[string]*group{}
	var order []string
	for _, req := range reqs {
		relations, defined := model.RelationsFor(req.Resource.Type, req.Action.Name)
		if !defined || !e.walks(model, req) {
			continue
		}
		who, err := e.subject(ctx, req.Subject.ID, sessionFromContext(req.Context))
		if err != nil {
			return err
		}
		held, err := e.holds(ctx, req.Subject.Type, req.Subject.ID, relations, req.Resource.Type,
			req.Resource.ID, who.facts.Groups)
		if err != nil {
			return err
		}
		if held == "" && who.userID != "" && who.userID != req.Subject.ID {
			if held, err = e.holds(ctx, req.Subject.Type, who.userID, relations, req.Resource.Type,
				req.Resource.ID, who.facts.Groups); err != nil {
				return err
			}
		}
		if held != "" {
			continue
		}
		subjects := walkSubjects(req, who.userID, who.facts.Groups)
		names := make([]string, len(subjects))
		for i, s := range subjects {
			names[i] = s[0] + "\x00" + s[1]
		}
		slices.Sort(names)
		key := strings.Join(names, "\x01")
		g := groups[key]
		if g == nil {
			g = &group{subjects: subjects}
			groups[key] = g
			order = append(order, key)
		}
		g.roots = append(g.roots, store.WalkRoot{Type: req.Resource.Type, ID: req.Resource.ID, Relations: relations})
	}
	for _, key := range order {
		g := groups[key]
		if err := store.SettleUnreached(ctx, e.s.db, e.orgID, model, g.subjects, g.roots, e.walked); err != nil {
			return err
		}
	}
	return nil
}

// walks says whether a subject with no relation of their own on this object could
// still hold one. With nothing read ahead that is not known, so it is looked for.
func (e *evaluation) walks(model *authzen.Model, req authzen.Request) bool {
	return e.tuples == nil || model.Walks(req.Resource.Type, req.Action.Name) ||
		e.sets[[2]string{req.Resource.Type, req.Resource.ID}]
}

// holds is store.HoldsAny, from what readAhead found when it has run.
func (e *evaluation) holds(ctx context.Context, subjectType, subjectID string, relations []string,
	objectType, objectID string, groups []string) (string, error) {
	if e.tuples == nil {
		return store.HoldsAny(ctx, e.s.db, e.orgID, subjectType, subjectID, relations, objectType, objectID, groups)
	}
	for _, relation := range relations {
		if e.tuples[store.Tuple{SubjectType: subjectType, SubjectID: subjectID, Relation: relation,
			ObjectType: objectType, ObjectID: objectID}] {
			return relation, nil
		}
		for _, g := range groups {
			if e.tuples[store.Tuple{SubjectType: "group", SubjectID: g, Relation: relation,
				ObjectType: objectType, ObjectID: objectID}] {
				return relation, nil
			}
		}
	}
	return "", nil
}

func (e *evaluation) authorizeProviders(ctx context.Context) ([]*provider.Provider, error) {
	if e.providerRead {
		return e.providers, nil
	}
	ps, err := store.LoadProviders(ctx, e.s.db, e.s.root, e.orgID, provider.HookAuthorize)
	if err != nil {
		return nil, err
	}
	e.providers, e.providerRead = ps, true
	return ps, nil
}

// decide is the single evaluation path. Every endpoint uses it, so a batch, a
// search and a single question can never disagree about the same request.
func (e *evaluation) decide(ctx context.Context, req authzen.Request) (authzen.Response, error) {
	model, err := e.loadModel(ctx)
	if err != nil {
		return authzen.Response{}, err
	}
	if model == nil {
		// No model means nothing is permitted. Denying rather than allowing:
		// an unconfigured authorization layer that says yes is worse than no
		// authorization layer at all, because the application believes it has one.
		return authzen.Response{
			Decision: false,
			Context: authzen.Reasons(
				"this organisation has no authorization model; run `signari authz model set`",
				"Access is not configured."),
		}, nil
	}

	relations, defined := model.RelationsFor(req.Resource.Type, req.Action.Name)
	if !defined {
		return authzen.Response{
			Decision: false,
			Context: authzen.Reasons(
				"the model defines no action \""+req.Action.Name+"\" on "+req.Resource.Type,
				"That action is not available."),
		}, nil
	}

	// Facts from OUR records, never from the request body.
	who, err := e.subject(ctx, req.Subject.ID, sessionFromContext(req.Context))
	if err != nil {
		return authzen.Response{}, err
	}
	userID, facts := who.userID, who.facts
	if facts.Now.IsZero() {
		// Even when the subject is not one of our users, the clock is ours.
		facts.Now = time.Now()
	}
	// The caller-asserted half, kept separate all the way through. A policy
	// file says which of its requirements read these, so an auditor can see
	// which survive a compromised relying party without asking anybody.
	facts.ResourceProps = req.Resource.Properties
	facts.Context = req.Context
	facts.IP = ipFromContext(req.Context)

	// The relation lookup uses the subject as GIVEN, so relations can be held
	// by things that are not users in our directory -- a service account, a
	// machine. Resolving to a user id only affects the facts.
	held, err := e.holds(ctx, req.Subject.Type, req.Subject.ID,
		relations, req.Resource.Type, req.Resource.ID, facts.Groups)
	if err != nil {
		return authzen.Response{}, err
	}
	if held == "" && userID != "" && userID != req.Subject.ID {
		// Asked by email, stored by id, or the other way round. Both are tried
		// rather than requiring the caller to know which form we keep.
		held, err = e.holds(ctx, req.Subject.Type, userID,
			relations, req.Resource.Type, req.Resource.ID, facts.Groups)
		if err != nil {
			return authzen.Response{}, err
		}
	}
	subjects := walkSubjects(req, userID, facts.Groups)
	if held == "" && e.walks(model, req) {
		if held, _, err = store.WalkRelationsWith(ctx, e.s.db, e.orgID, model, subjects, relations,
			req.Resource.Type, req.Resource.ID, e.walked); err != nil {
			return authzen.Response{}, err
		}
	}
	if held == "" {
		return authzen.Response{
			Decision: false,
			Context: authzen.Reasons(
				"the subject holds none of "+joinNames(relations)+" on "+
					authzen.Ref(req.Resource.Type, req.Resource.ID),
				"You do not have access to this."),
		}, nil
	}
	why, err := store.NarrowingRefusal(ctx, e.s.db, e.orgID, model, subjects, req.Action.Name,
		req.Resource.Type, req.Resource.ID)
	if err != nil {
		return authzen.Response{}, err
	}
	if why != "" {
		return authzen.Response{
			Decision: false,
			Context:  authzen.Reasons(why, "You do not have access to this."),
		}, nil
	}

	// The condition, which is the part a relation graph cannot express.
	if cond, has := model.ConditionFor(req.Resource.Type, req.Action.Name); has {
		if !cond.SatisfiedBy(facts) {
			need := cond.Unmet(facts)
			why := "the action requires " + need + ", which this request did not show"
			if !facts.FromSession && (cond.MFA || cond.DeviceManaged || cond.DeviceCompliant || cond.MaxRisk > 0) {
				// The condition is about a session, and none was named -- or the
				// one named is not this subject's live session. Refused rather
				// than guessed: a rule demanding a second factor must not be
				// satisfied by the absence of evidence.
				why = "the action requires " + need + ", and no live session for " +
					"this subject was named, so nothing could be shown -- pass " +
					"the session's sid in `context`"
			}
			return authzen.Response{
				Decision: false,
				Context: authzen.Reasons(
					"the subject holds "+held+" but "+why,
					"You need to sign in again with additional verification."),
			}, nil
		}
	}

	// Everything local says yes. An operator's own policy service gets the last
	// word -- and only ever a veto. See consultAuthorizeProvider.
	//
	// A provider row that will not load is a configuration fault, not a decision.
	// Failing the request rather than silently allowing: the operator registered
	// something, and quietly ignoring it is the "a written policy governs
	// nothing" bug.
	ps, err := e.authorizeProviders(ctx)
	if err != nil {
		return authzen.Response{}, err
	}
	for _, p := range ps {
		if resp, vetoed := e.s.consultAuthorizeProvider(ctx, p, req, held); vetoed {
			return resp, nil
		}
	}

	return authzen.Response{
		Decision: true,
		Context:  map[string]any{"relation": held},
	}, nil
}

// consultAuthorizeProvider asks the operator's external policy service (ADR-011).
//
// # Deny-only, and this is the load-bearing decision
//
// The provider is consulted ONLY after everything local has already said yes,
// and it can only turn that into a no. It can never grant access the model
// refused.
//
// The alternative -- delegating the decision outright -- reads as more powerful
// and is a much larger transfer of trust: the relation graph, the conditions, the
// second-factor requirements would all become advisory, overridable by whatever
// answers an HTTP request. Composing the two as AND means the external service
// can tighten access and cannot loosen it, so adding one can never weaken a
// guarantee that already holds. An operator wanting to GRANT access adds a
// relation, which is what the model is for.
//
// Because of that ordering it also costs nothing on the deny path: a request that
// was going to be refused never makes a network call.
//
// # The wire format is AuthZEN, not something invented here
//
// This engine implements the AuthZEN PDP side already, so calling somebody else's
// PDP is the same specification pointed the other way. A bespoke JSON body would
// be a second dialect of a protocol already spoken, and would mean an integrator
// could not point an existing conformant PDP at it.
//
// Returns (response, vetoed). vetoed=false means carry on with the local allow,
// whether that is because no provider is registered, because it allowed, or
// because it was unreachable and declared fail_open.
func (s *Server) consultAuthorizeProvider(ctx context.Context, p *provider.Provider,
	req authzen.Request, held string) (authzen.Response, bool) {

	if p == nil {
		return authzen.Response{}, false
	}

	var answer providerAnswer
	callErr := p.Call(ctx, s.outboundClient(p.Timeout), req, &answer)

	if callErr != nil {
		// Logged either way. A fail_open provider that has silently stopped
		// answering means an operator's veto is no longer being enforced, and
		// nothing else would record that.
		if p.Decide(callErr) {
			s.log.WarnContext(ctx, "the authorization provider did not answer; continuing because "+
				"it is registered fail_open",
				"provider", p.Name, "err", callErr, "correlation_id", correlationID(ctx))
		} else {
			s.log.ErrorContext(ctx, "the authorization provider did not answer; denying because it "+
				"is registered fail_closed",
				"provider", p.Name, "err", callErr, "correlation_id", correlationID(ctx))
		}
	}

	return combineProviderAnswer(p.Name, p.Decide(callErr), callErr, answer, held)
}

// providerAnswer is what a provider returns.
type providerAnswer struct {
	Decision bool           `json:"decision"`
	Context  map[string]any `json:"context"`
}

// combineProviderAnswer applies the composition rule.
//
// Pure, and separated from the call so the rule can be read and tested on its
// own. The whole security argument of this hook is three lines long, and burying
// it inside HTTP handling is how it would come to be changed by accident:
//
//   - the provider is only ever consulted after a local ALLOW, so a veto is the
//     only outcome it can produce;
//   - an unanswered call is resolved by the provider's declared mode, never by a
//     default;
//   - a provider answering "allow" changes nothing, because the local decision
//     was already allow.
//
// proceed is p.Decide(callErr): true when the call succeeded, or when it failed
// and the provider is fail_open.
func combineProviderAnswer(name string, proceed bool, callErr error,
	answer providerAnswer, held string) (authzen.Response, bool) {

	if callErr != nil {
		if proceed {
			// fail_open: keep the local allow.
			return authzen.Response{}, false
		}
		return authzen.Response{
			Decision: false,
			Context: authzen.Reasons(
				"the external authorization provider \""+name+"\" could not be "+
					"reached and is registered fail_closed",
				"Access could not be confirmed. Try again shortly."),
		}, true
	}

	if answer.Decision {
		// Allowed by both. Nothing to add: the local response already carries the
		// relation that granted it, which is the more useful reason of the two.
		return authzen.Response{}, false
	}
	return authzen.Response{
		Decision: false,
		Context: authzen.Reasons(
			"the subject holds "+held+", and the external authorization provider \""+
				name+"\" refused",
			"You do not have access to this."),
	}, true
}

// outboundClient is the HTTP client for provider calls and for requests to an
// upstream identity provider.
//
// safedial, so a URL that resolves into the private network is refused at DIAL
// time as well as at registration. The two checks are not redundant: DNS can
// change between them, which is the whole rebinding technique. An upstream that
// really is internal is named in SIGNARI_OUTBOUND_ALLOW_PRIVATE.
func (s *Server) outboundClient(timeout time.Duration) *http.Client {
	if s.outboundHTTP != nil {
		return s.outboundHTTP(timeout)
	}
	return safedial.Client(timeout)
}

// handleAuthzSearchResource answers "what may this subject act on".
func (s *Server) handleAuthzSearchResource(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	orgID, ok := s.authzCaller(w, r)
	if !ok {
		return
	}
	req, ok := decodeSearch(w, r)
	if !ok {
		return
	}
	if req.Subject == nil || req.Subject.ID == "" || req.Action == nil ||
		req.Action.Name == "" || req.Resource == nil || req.Resource.Type == "" {
		authzError(w, http.StatusBadRequest,
			"subject.id, action.name and resource.type are required")
		return
	}

	model, err := store.LoadModel(ctx, s.db, orgID)
	if err != nil || model == nil {
		s.searchUnavailable(w, r, err)
		return
	}
	relations, defined := model.RelationsFor(req.Resource.Type, req.Action.Name)
	if !defined {
		echoRequestID(w, r)
		writeJSONResponse(w, http.StatusOK, authzen.SearchResponse{Results: []authzen.Item{}})
		return
	}

	facts := s.factsFor(ctx, orgID, req.Subject.ID, req.Context)
	limit, after, perr := pageOf(req)
	if perr != nil {
		authzError(w, http.StatusBadRequest, perr.Error())
		return
	}
	everything, werr := s.searchesEverything(ctx, orgID, model, req.Resource.Type, req.Action.Name)
	if werr != nil {
		s.log.ErrorContext(ctx, "reading whether a search can start from a row", "err", werr)
		authzError(w, http.StatusInternalServerError, "the search could not be run")
		return
	}
	ids, more, cursor, err := s.decidedPage(ctx, orgID, limit, after,
		func(after string, n int) ([]string, bool, error) {
			if everything {
				return store.ObjectsOfType(ctx, s.db, orgID, req.Resource.Type, n, after)
			}
			return store.ObjectsWith(ctx, s.db, orgID, req.Subject.Type,
				req.Subject.ID, relations, req.Resource.Type, facts.Groups, n, after)
		},
		func(id string) authzen.Request {
			return authzen.Request{Subject: *req.Subject, Action: *req.Action,
				Resource: authzen.Resource{Type: req.Resource.Type, ID: id}, Context: req.Context}
		})
	if err != nil {
		s.log.ErrorContext(ctx, "searching resources", "err", err)
		authzError(w, http.StatusInternalServerError, "the search could not be run")
		return
	}
	items := make([]authzen.Item, 0, len(ids))
	for _, id := range ids {
		items = append(items, authzen.Item{Type: req.Resource.Type, ID: id})
	}
	echoRequestID(w, r)
	writeJSONResponse(w, http.StatusOK, authzen.SearchResponse{
		Results: items,
		Page:    pageResponse(req, items, more, cursor),
	})
}

// searchScan bounds how many candidates one page of a search runs through the
// full evaluation. Every candidate costs what an evaluation costs, and a
// provider veto is a network call, so an unbounded page is a way to make the
// PDP do arbitrary work on one request.
const searchScan = 200

// decidedPage fills one page of a search with candidates that decide() allows.
//
// The relation lookup alone is not the answer. It skipped the action's
// condition, the operator's provider veto and whatever else decide() checks, so
// a search listed documents an evaluation of the same triple refused --
// AuthZEN's search exists so a PEP can render a list it may then act on, and a
// list containing what it may not is worse than no list. Each candidate is
// asked the same question an evaluation would ask, through the same function.
//
// The cursor is the last candidate SCANNED, not the last one returned, so the
// next page resumes after everything already considered. A page may come back
// short, or empty, with a next token when the scan stopped at searchScan.
func (s *Server) decidedPage(ctx context.Context, orgID string, limit int, after string,
	fetch func(after string, n int) ([]string, bool, error),
	ask func(id string) authzen.Request) (allowed []string, more bool, cursor string, err error) {

	want := limit
	if want <= 0 || want > searchScan {
		want = searchScan
	}
	cursor = after
	scanned := 0
	e := s.newEvaluation(orgID)
	for {
		batch, rest, err := fetch(cursor, want)
		if err != nil {
			return nil, false, "", err
		}
		questions := make([]authzen.Request, len(batch))
		for i, id := range batch {
			questions[i] = ask(id)
		}
		if err := e.readAhead(ctx, questions); err != nil {
			return nil, false, "", err
		}
		for i, id := range batch {
			resp, err := e.decide(ctx, questions[i])
			if err != nil {
				return nil, false, "", err
			}
			cursor, scanned = id, scanned+1
			if resp.Decision {
				allowed = append(allowed, id)
			}
			if len(allowed) == want || scanned == searchScan {
				// Stopped early: whatever is left of this batch, and whatever
				// the store had beyond it, is for the next page.
				return allowed, i < len(batch)-1 || rest, cursor, nil
			}
		}
		if !rest {
			return allowed, false, cursor, nil
		}
	}
}

// searchesEverything says a search's candidates cannot come from rows naming what it
// starts from: a document held through its folder has none naming the person, so
// every candidate is taken and decided. decidedPage bounds what one page reads, so a
// search of this kind is slower, and is the same answer a decision would give.
func (s *Server) searchesEverything(ctx context.Context, orgID string, model *authzen.Model,
	objectType, action string) (bool, error) {
	if model.Walks(objectType, action) {
		return true, nil
	}
	return store.AnySubjectSets(ctx, s.db, orgID)
}

// handleAuthzSearchSubject answers "who may act on this".
func (s *Server) handleAuthzSearchSubject(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	orgID, ok := s.authzCaller(w, r)
	if !ok {
		return
	}
	req, ok := decodeSearch(w, r)
	if !ok {
		return
	}
	if req.Resource == nil || req.Resource.Type == "" || req.Resource.ID == "" ||
		req.Action == nil || req.Action.Name == "" {
		authzError(w, http.StatusBadRequest,
			"resource.type, resource.id and action.name are required")
		return
	}

	model, err := store.LoadModel(ctx, s.db, orgID)
	if err != nil || model == nil {
		s.searchUnavailable(w, r, err)
		return
	}
	relations, defined := model.RelationsFor(req.Resource.Type, req.Action.Name)
	if !defined {
		echoRequestID(w, r)
		writeJSONResponse(w, http.StatusOK, authzen.SearchResponse{Results: []authzen.Item{}})
		return
	}
	limit, after, perr := pageOf(req)
	if perr != nil {
		authzError(w, http.StatusBadRequest, perr.Error())
		return
	}
	everything, werr := s.searchesEverything(ctx, orgID, model, req.Resource.Type, req.Action.Name)
	if werr != nil {
		s.log.ErrorContext(ctx, "reading whether a search can start from a row", "err", werr)
		authzError(w, http.StatusInternalServerError, "the search could not be run")
		return
	}
	ids, more, cursor, err := s.decidedPage(ctx, orgID, limit, after,
		func(after string, n int) ([]string, bool, error) {
			if everything {
				return store.PeopleInRelations(ctx, s.db, orgID, n, after)
			}
			return store.SubjectsWith(ctx, s.db, orgID, relations,
				req.Resource.Type, req.Resource.ID, n, after)
		},
		func(id string) authzen.Request {
			return authzen.Request{Subject: authzen.Subject{Type: "user", ID: id},
				Action: *req.Action, Resource: *req.Resource, Context: req.Context}
		})
	if err != nil {
		s.log.ErrorContext(ctx, "searching subjects", "err", err)
		authzError(w, http.StatusInternalServerError, "the search could not be run")
		return
	}
	items := make([]authzen.Item, 0, len(ids))
	for _, id := range ids {
		items = append(items, authzen.Item{Type: "user", ID: id})
	}
	echoRequestID(w, r)
	writeJSONResponse(w, http.StatusOK, authzen.SearchResponse{
		Results: items,
		Page:    pageResponse(req, items, more, cursor),
	})
}

// handleAuthzSearchAction answers "what may this subject do to this".
func (s *Server) handleAuthzSearchAction(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	orgID, ok := s.authzCaller(w, r)
	if !ok {
		return
	}
	req, ok := decodeSearch(w, r)
	if !ok {
		return
	}
	if req.Subject == nil || req.Subject.ID == "" || req.Resource == nil ||
		req.Resource.Type == "" {
		authzError(w, http.StatusBadRequest, "subject.id and resource.type are required")
		return
	}

	model, err := store.LoadModel(ctx, s.db, orgID)
	if err != nil || model == nil {
		s.searchUnavailable(w, r, err)
		return
	}
	t, known := model.Types[req.Resource.Type]
	if !known {
		echoRequestID(w, r)
		writeJSONResponse(w, http.StatusOK, authzen.SearchResponse{Results: []authzen.Item{}})
		return
	}

	// Each candidate action goes through `decide`, so the answer here and the
	// answer to a direct evaluation of the same triple cannot differ. Two code
	// paths would eventually disagree, and the one nobody tested is the one an
	// application would rely on.
	questions := make([]authzen.Request, 0, len(t.Permissions))
	for action := range t.Permissions {
		questions = append(questions, authzen.Request{
			Subject:  *req.Subject,
			Resource: *req.Resource,
			Action:   authzen.Action{Name: action},
			Context:  req.Context,
		})
	}
	e := s.newEvaluation(orgID)
	if err := e.readAhead(ctx, questions); err != nil {
		s.log.ErrorContext(ctx, "searching actions", "err", err)
		authzError(w, http.StatusInternalServerError, "the search could not be run")
		return
	}
	var items []authzen.Item
	for _, question := range questions {
		resp, err := e.decide(ctx, question)
		if err != nil {
			s.log.ErrorContext(ctx, "searching actions", "err", err)
			authzError(w, http.StatusInternalServerError, "the search could not be run")
			return
		}
		if resp.Decision {
			// `name`, not `id`: the specification's action results carry a name
			// alone (section 8.6.2), and a client looking for it finds nothing
			// if we send an id.
			items = append(items, authzen.Item{Name: question.Action.Name})
		}
	}
	sortItems(items)
	if items == nil {
		items = []authzen.Item{}
	}
	echoRequestID(w, r)
	writeJSONResponse(w, http.StatusOK, authzen.SearchResponse{
		Results: items,
		Page:    &authzen.PageResponse{Count: len(items)},
	})
}

// pageOf reads the request's page object.
//
// The token IS the last id of the previous page, base64url so it is opaque to
// the caller as §8.2 requires ("an opaque string value"). Opaque matters: a
// caller that can construct a token by hand can walk somebody else's result set
// from the middle.
// pageOf reads the pagination parameters and enforces §8.2's request binding.
//
//	"When a request contains a token, all entities (e.g., subject, resource,
//	action, context) and pagination parameters (e.g., limit) MUST be identical to
//	the preceding request. PDPs SHOULD return an error when any entity or
//	parameter has been changed."
//
// The token used to be the cursor and nothing else, base64 of the last id. That
// made the rule unenforceable rather than unenforced: with no record of what the
// first request asked, a second request carrying the same token but a different
// subject is indistinguishable from a legitimate continuation.
//
// What that produced was not a disclosure -- the search still runs against the
// NEW subject, so nobody sees another principal's rows -- but silent nonsense: a
// page of the new subject's results starting at a cursor from the old subject's
// ordering, skipping everything before it. The caller has no way to know, and
// "some resources are missing" is the hardest kind of bug to report.
//
// The token now carries a fingerprint of the request it was issued for. A
// changed entity is refused by name, which is what §8.2 asks for and what makes
// the failure legible.
func pageOf(req authzen.SearchRequest) (limit int, after string, err error) {
	if req.Page == nil {
		return 0, "", nil
	}
	limit = req.Page.Limit
	if limit < 0 {
		return 0, "", fmt.Errorf("page.limit must not be negative")
	}
	if req.Page.Token == "" {
		return limit, "", nil
	}
	raw, derr := base64.RawURLEncoding.DecodeString(req.Page.Token)
	if derr != nil {
		return 0, "", fmt.Errorf("page.token is not a token this PDP issued")
	}
	fp, cursor, ok := strings.Cut(string(raw), ".")
	if !ok {
		return 0, "", fmt.Errorf("page.token is not a token this PDP issued")
	}
	if fp != searchFingerprint(req) {
		return 0, "", fmt.Errorf("page.token was issued for a different search: " +
			"section 8.2 requires every entity and pagination parameter to be " +
			"identical to the request that produced the token, and at least one " +
			"of subject, action, resource, context or limit has changed")
	}
	return limit, cursor, nil
}

// searchFingerprint identifies the request a page token belongs to.
//
// Everything §8.2 names -- the entities and the pagination parameters -- and
// nothing else. The token itself is excluded for the obvious reason, and
// page.properties is excluded because §8.2.1 allows extensions there whose
// meaning this PDP does not define.
//
// Truncated to twelve bytes. This is a consistency check, not an authenticator:
// the token is already opaque and a PEP that wants a different search can simply
// ask for one. Twelve bytes is far past accidental collision and keeps the token
// short enough to sit in a JSON body without comment.
func searchFingerprint(req authzen.SearchRequest) string {
	h := sha256.New()
	enc := json.NewEncoder(h)
	_ = enc.Encode(req.Subject)
	_ = enc.Encode(req.Resource)
	_ = enc.Encode(req.Action)
	_ = enc.Encode(req.Context)
	if req.Page != nil {
		_ = enc.Encode(req.Page.Limit)
	}
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)[:12])
}

// pageResponse builds the page object the specification requires.
//
// §8.2.2: "Any Search API Response MAY include a page object, but if a response
// does not contain the entire result set, it MUST include this object", and
// next_token is REQUIRED within it, empty when there are no more results.
//
// The first version returned only a count and truncated silently at 1000. A
// caller with 1001 accessible documents was told about 1000 and had no way to
// know -- which for an authorization search is worse than an error, because the
// answer looks complete.
// pageResponse builds §8.2.2's page object.
//
// NextToken is left empty when the result set is exhausted rather than omitted:
// "If there are no more results after this page, its value MUST be an empty
// string." The struct tag carries no omitempty for the same reason.
func pageResponse(req authzen.SearchRequest, items []authzen.Item, more bool, lastID string) *authzen.PageResponse {
	p := &authzen.PageResponse{Count: len(items)}
	if more && lastID != "" {
		// The fingerprint travels with the cursor so the next request can be
		// checked against the one that produced it.
		p.NextToken = base64.RawURLEncoding.EncodeToString(
			[]byte(searchFingerprint(req) + "." + lastID))
	}
	return p
}

// factsFor is the shared subject lookup for the search endpoints.
func (s *Server) factsFor(ctx context.Context, orgID, subjectID string,
	reqCtx map[string]any) authzen.Facts {

	userID, err := store.ResolveSubject(ctx, s.db, orgID, subjectID)
	if err != nil || userID == "" {
		return authzen.Facts{}
	}
	facts, err := store.SubjectFacts(ctx, s.db, orgID, userID, sessionFromContext(reqCtx))
	if err != nil {
		return authzen.Facts{}
	}
	return facts
}

func (s *Server) searchUnavailable(w http.ResponseWriter, r *http.Request, err error) {
	if err != nil {
		s.log.ErrorContext(r.Context(), "loading the authorization model", "err", err)
		authzError(w, http.StatusInternalServerError, "the model could not be loaded")
		return
	}
	// No model: an empty result, not an error. "Nothing" is the honest answer
	// when nothing has been granted.
	echoRequestID(w, r)
	writeJSONResponse(w, http.StatusOK, authzen.SearchResponse{Results: []authzen.Item{}})
}

func decodeSearch(w http.ResponseWriter, r *http.Request) (authzen.SearchRequest, bool) {
	var req authzen.SearchRequest
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		authzError(w, http.StatusBadRequest, "the request body could not be read")
		return req, false
	}
	if err := authzen.Decode(body, &req); err != nil {
		authzError(w, http.StatusBadRequest, err.Error())
		return req, false
	}
	return req, true
}

// sessionFromContext reads the sid a caller supplied, if any.
//
// The caller may name a session but cannot describe it. What that session
// proved is read from our own row -- naming one it does not own gets the facts
// of a session that does not match, which is to say none.
func sessionFromContext(ctx map[string]any) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx["sid"].(string); ok {
		return v
	}
	if v, ok := ctx["session_id"].(string); ok {
		return v
	}
	return ""
}

// ipFromContext reads the address the caller says the request came from.
//
// Asserted, not observed: the PDP is being asked about somebody else's request,
// so there is no connection to read it from. Policies that use it say so, under
// `asserted:`.
func ipFromContext(ctx map[string]any) string {
	if ctx == nil {
		return ""
	}
	for _, k := range []string{"ip", "ip_address", "remote_addr"} {
		if v, ok := ctx[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// echoRequestID returns X-Request-ID, which the specification requires when the
// caller sent one.
func echoRequestID(w http.ResponseWriter, r *http.Request) {
	if id := r.Header.Get("X-Request-ID"); id != "" && len(id) <= 200 {
		w.Header().Set("X-Request-ID", id)
	}
}

func authzError(w http.ResponseWriter, code int, msg string) {
	writeJSONResponse(w, code, map[string]any{"error": msg})
}

func writeJSONResponse(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func joinNames(names []string) string {
	switch len(names) {
	case 0:
		return "any relation"
	case 1:
		return names[0]
	}
	out := ""
	for i, n := range names {
		switch {
		case i == 0:
			out = n
		case i == len(names)-1:
			out += " or " + n
		default:
			out += ", " + n
		}
	}
	return out
}

func sortItems(items []authzen.Item) {
	for i := 1; i < len(items); i++ {
		for j := i; j > 0 && items[j].Name < items[j-1].Name; j-- {
			items[j], items[j-1] = items[j-1], items[j]
		}
	}
}

// authzCaller authenticates the application asking, and tells us which
// organisation it may ask about.
//
// A `pdp` outpost token. Reusing outposts rather than inventing a credential
// type means issuance, rate limiting, enable/disable and revocation are the
// ones that already exist and are already tested -- a second credential type is
// a second set of those to get wrong.
//
// The organisation comes from the TOKEN, never from the request. A body-supplied
// org id is a body-supplied answer to "whose data may I ask about".
func (s *Server) authzCaller(w http.ResponseWriter, r *http.Request) (string, bool) {
	orgID, kind, _, ok := s.outpostAuth(w, r)
	if !ok {
		return "", false
	}
	if kind != "pdp" {
		// A token issued for something else is refused rather than accepted.
		// An LDAP outpost's token reaching the authorization API would let
		// whatever holds it ask about every relation in the organisation.
		writeError(w, http.StatusForbidden, "forbidden",
			"this token was issued for a "+kind+" outpost; the authorization API "+
				"needs one issued for a pdp outpost")
		return "", false
	}
	return orgID, true
}

// handleAuthzMetadata publishes the Policy Decision Point metadata document.
//
//	GET /.well-known/authzen-configuration
//
// Section 9. RECOMMENDED rather than required, but it is how a policy
// enforcement point discovers which of the five APIs this PDP actually answers
// -- and the specification is explicit that "the absence of any of these
// parameters is sufficient for the PEP to determine that the PDP is not
// capable". Without the document a PEP has to try each endpoint and infer
// capability from a 404, which is guessing.
//
// `policy_decision_point` is REQUIRED and exists to prevent **PDP mix-up
// attacks**: a PEP that fetched metadata from one place and sent decisions to
// another would be asking the wrong system whether to permit an action. The
// value returned MUST be identical to the identifier the well-known URI was
// derived from (§9.2.3), which is why it is built from the configured issuer
// rather than from the request's Host header -- a Host an attacker controls is
// exactly how a mix-up starts.
func (s *Server) handleAuthzMetadata(w http.ResponseWriter, r *http.Request) {
	base := strings.TrimRight(s.cfg.Issuer, "/")
	w.Header().Set("Content-Type", "application/json")
	// Cacheable: it changes when the deployment is reconfigured, not per
	// request, and a PEP re-fetching it on every decision would put us on its
	// critical path twice.
	w.Header().Set("Cache-Control", "public, max-age=300")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"policy_decision_point":      base,
		"access_evaluation_endpoint": base + "/access/v1/evaluation",
		// The rest are OPTIONAL, and their presence is the capability
		// declaration. We answer all of them, so all of them are listed.
		"access_evaluations_endpoint": base + "/access/v1/evaluations",
		"search_subject_endpoint":     base + "/access/v1/search/subject",
		"search_action_endpoint":      base + "/access/v1/search/action",
		"search_resource_endpoint":    base + "/access/v1/search/resource",
	})
}
