package graspci

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/nixprovider"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/store"
)

var ErrNixObservationLease = errors.New("lost Nix observation lease")

// NixAttemptDriver owns transport for a single retained allocation. The run
// scheduler owns lease renewal, attempt creation and terminal aggregation.
type NixAttemptDriver struct {
	Ledger    *store.ParityCILedger
	Dialer    nixprovider.Dialer
	Validator nixprovider.Validator
	// Authorize rechecks repository and provider policy before every exact-byte
	// redelivery. Revocation suppresses sends without suppressing observation.
	Authorize       func(context.Context, store.CINixAllocation) (bool, error)
	Retry           func(context.Context, store.CINixAllocation, nixprovider.Observation) (bool, error)
	Wake            func()
	ReceiptWake     func()
	InvalidEvidence func(error)
}

func (d NixAttemptDriver) Drive(ctx context.Context, lease store.ParityCILease, row store.CINixAllocation) error {
	if d.Ledger == nil || d.Authorize == nil || row.RunID != lease.RunID {
		return errors.New("invalid Nix driver ownership")
	}
	a, err := signedNixAllocation(row)
	if err != nil {
		return err
	}
	if row.AcceptedResult != "" {
		return nil
	}
	current := func(ctx context.Context) (store.ParityCILease, string, error) {
		latest, state, _, ok, err := d.Ledger.RefreshLease(ctx, lease)
		if err != nil {
			return latest, state, err
		}
		if !ok {
			return latest, state, ErrNixObservationLease
		}
		return latest, state, nil
	}
	if _, _, err := current(ctx); err != nil {
		return err
	}
	previous, err := loadNixProgress(ctx, d.Ledger, row, d.Validator, a)
	if err != nil {
		return err
	}
	var envelope nostr.Event
	if err := json.Unmarshal(a.Raw, &envelope); err != nil {
		return err
	}
	secretBearing := envelope.Content != "" || tagValue(envelope, "secret") != ""
	check := func(ctx context.Context, latest store.ParityCILease) error {
		if !secretBearing || row.Acknowledged {
			return nil
		}
		err := d.Ledger.CheckNixSecretGrant(ctx, latest, row.ID)
		if errors.Is(err, store.ErrCINixStaleGrant) {
			if d.Wake != nil {
				d.Wake()
			}
			return ErrNixObservationLease
		}
		return err
	}
	latest, _, err := current(ctx)
	if err != nil {
		return err
	}
	if err = check(ctx, latest); err != nil && !errors.Is(err, store.ErrCINixSecretSendDenied) {
		return err
	}
	delivery := nixprovider.Delivery{Dialer: d.Dialer, ObserverError: d.InvalidEvidence,
		MayPublish: func(ctx context.Context) (bool, error) {
			latest, state, err := current(ctx)
			if err != nil || state != "active" && state != "interrupted" {
				return false, err
			}
			allowed, err := d.Ledger.NixAllocationMaySend(ctx, lease.RunID, row.ID)
			if err != nil || !allowed {
				return false, err
			}
			if err := check(ctx, latest); err != nil {
				if errors.Is(err, store.ErrCINixSecretSendDenied) {
					return false, nil
				}
				return false, err
			}
			return d.Authorize(ctx, row)
		},
		Receipt: func(ctx context.Context, endpoint string, frame relay.Frame, err error) error {
			if errors.Is(err, store.ErrCINixStaleGrant) {
				if d.Wake != nil {
					d.Wake()
				}
				return ErrNixObservationLease
			}
			if err != nil || !frame.OK {
				return nil
			}
			latest, _, err := current(ctx)
			if err != nil {
				return err
			}
			accepted, err := d.Ledger.RecordNixReceipt(ctx, latest, row.ID, endpoint)
			if err != nil {
				return err
			}
			if !accepted {
				return ErrNixObservationLease
			}
			if d.ReceiptWake != nil {
				d.ReceiptWake()
			}
			return nil
		},
		Observe: func(ctx context.Context, ev nostr.Event, endpoint string) (bool, bool, error) {
			if previous != nil && ev.ID == previous.EventID {
				return true, false, nil
			}
			obs, err := d.Validator.Validate(ctx, a, ev, endpoint, nostr.Now(), previous)
			if err != nil {
				if d.InvalidEvidence != nil {
					d.InvalidEvidence(err)
				}
				return false, false, nil
			}
			latest, state, err := current(ctx)
			if err != nil {
				return false, false, err
			}
			raw, err := json.Marshal(ev)
			if err != nil {
				return false, false, err
			}
			e := store.CINixEvidence{Allocation: row.ID, ID: ev.ID.Hex(), Raw: raw, Relay: endpoint, Signer: ev.PubKey.Hex(), Conclusion: obs.Binding.Conclusion, Terminal: ev.Kind == wire.JobResult}
			for step, detail := range obs.Steps {
				if detail.Ready {
					e.ReadySteps = append(e.ReadySteps, step)
				}
			}
			slices.Sort(e.ReadySteps)
			if e.Terminal && d.Retry != nil && state != "cancelling" {
				e.Retry, err = d.Retry(ctx, row, obs)
				if err != nil {
					return false, false, err
				}
			}
			added, err := d.Ledger.AcceptNixEvidence(ctx, latest, e)
			if err != nil {
				return false, false, err
			}
			if !added {
				// A concurrent control can advance the revision. Let the scheduler
				// reattach observation from the retained history with its latest fence.
				return false, false, ErrNixObservationLease
			}
			if d.Wake != nil {
				d.Wake()
			}
			if !e.Terminal {
				previous = &obs
			}
			return true, e.Terminal, nil
		},
	}
	if secretBearing {
		delivery.PublishFence = func(ctx context.Context, write func() error) error {
			latest, _, err := current(ctx)
			if err != nil {
				return err
			}
			allowed, err := d.Authorize(ctx, row)
			if err != nil {
				return err
			}
			if !allowed {
				return store.ErrCINixSecretSendDenied
			}
			return d.Ledger.PublishNixSecretGrant(ctx, latest, row.ID, write)
		}
	}
	return delivery.Run(ctx, a, row.Acknowledged)
}

func (d NixAttemptDriver) Cancel(ctx context.Context, lease store.ParityCILease, row store.CINixAllocation, sign func(*nostr.Event) error) (bool, error) {
	if d.Ledger == nil || row.RunID != lease.RunID {
		return false, ErrNixObservationLease
	}
	latest, state, binding, ok, err := d.Ledger.RefreshLease(ctx, lease)
	if err != nil || !ok {
		return false, err
	}
	if (state != "cancelling" && row.Cancellation != "requested") || row.AcceptedResult != "" {
		return false, nil
	}
	var control struct {
		Kind nostr.Kind `json:"cancel_kind"`
	}
	if err := json.Unmarshal([]byte(binding), &control); err != nil {
		return false, err
	}
	if state != "cancelling" && row.Cancellation == "requested" {
		control.Kind = wire.WorkflowCancel
	}
	if control.Kind != wire.WorkflowCancel && control.Kind != wire.WorkflowForce {
		return false, errors.New("missing durable Nix cancellation intent")
	}
	a, err := signedNixAllocation(row)
	if err != nil {
		return false, err
	}
	ev, err := nixprovider.BuildCancellation(a, nostr.Now(), control.Kind == wire.WorkflowForce, sign)
	if err != nil {
		return false, err
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return false, err
	}
	return d.Ledger.QueueNixCancellation(ctx, latest, row.ID, raw)
}

func loadNixProgress(ctx context.Context, ledger *store.ParityCILedger, row store.CINixAllocation, validator nixprovider.Validator, allocation nixprovider.SignedAllocation) (*nixprovider.Observation, error) {
	raw, endpoint, err := ledger.LatestNixProgress(ctx, row.RunID, row.ID)
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	var event nostr.Event
	if err := json.Unmarshal(raw, &event); err != nil {
		return nil, err
	}
	// Expiry prevents fresh admission, not checking identity against later evidence.
	p, err := validator.Validate(ctx, allocation, event, endpoint, event.CreatedAt, nil)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func signedNixAllocation(row store.CINixAllocation) (nixprovider.SignedAllocation, error) {
	id, err := nostr.IDFromHex(row.ID)
	if err != nil {
		return nixprovider.SignedAllocation{}, err
	}
	return nixprovider.SignedAllocation{ID: id, Raw: row.Raw, Advertisement: row.Advertisement, InboxRelays: row.InboxRelays, ResultRelays: row.ResultRelays, LatestStart: nostr.Timestamp(row.StartDeadline.Unix())}, nil
}
