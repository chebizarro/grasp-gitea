package repoadmission

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"time"

	"github.com/sharegap/grasp-gitea/internal/store"
)

// RunRepositoryConsumer preserves ordering per repository without stalling the
// global feed when one repository is unavailable. Deferral is durable before
// the global cursor advances; all replayed work is checked for visibility.
func (s *Service) RunRepositoryConsumer(ctx context.Context, name string, logger *slog.Logger, handle func(context.Context, FeedItem) error) {
	retryTurn := false
	for ctx.Err() == nil {
		wake := s.feedWake()
		now := time.Now()
		due, err := s.consumeRepository(ctx, name, now, retryTurn, logger, handle)
		retryTurn = !retryTurn
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			logger.Warn("repository feed storage failed", "consumer", name, "error", err)
			due = now.Add(time.Second)
			wake = nil
		} else if !due.IsZero() && !due.After(now) {
			continue
		}
		var timer *time.Timer
		var deadline <-chan time.Time
		if !due.IsZero() {
			timer = time.NewTimer(time.Until(due))
			deadline = timer.C
		}
		select {
		case <-ctx.Done():
		case <-wake:
		case <-deadline:
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

func (s *Service) consumeRepository(ctx context.Context, name string, now time.Time, retryTurn bool, logger *slog.Logger, handle func(context.Context, FeedItem) error) (time.Time, error) {
	started := time.Now()
	seq, due, attempt, err := s.ledger.NextDeferredAdmission(ctx, name)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, err
	}
	if errors.Is(err, sql.ErrNoRows) {
		due = time.Time{}
	}
	var fresh store.AdmissionFeedItem
	var freshErr error
	if !retryTurn {
		fresh, freshErr = s.ledger.NextAdmissionFeed(ctx, name)
	}
	if seq != 0 && !due.After(now) && (retryTurn || errors.Is(freshErr, sql.ErrNoRows)) {
		row, err := s.ledger.AdmissionFeedAt(ctx, seq)
		if err != nil {
			return time.Time{}, err
		}
		retry := time.Time{}
		task, cancel := context.WithTimeout(ctx, 30*time.Second)
		err = s.handleAdmissionFeed(task, row, handle)
		cancel()
		if err != nil {
			retry = now.Add(time.Since(started) + (time.Second << min(attempt, 6)))
			logger.Warn("repository reflection deferred", "coordinate", row.Coordinate, "sequence", seq, "error", err)
		}
		return now, s.ledger.FinishDeferredAdmission(ctx, name, seq, retry, attempt+1)
	}
	if retryTurn {
		fresh, freshErr = s.ledger.NextAdmissionFeed(ctx, name)
	}
	row, err := fresh, freshErr
	if errors.Is(err, sql.ErrNoRows) {
		return due, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	blocked, err := s.ledger.HasDeferredAdmission(ctx, name, row.Coordinate)
	if err != nil {
		return time.Time{}, err
	}
	if blocked {
		return now, s.ledger.DeferAdmissionFeed(ctx, name, row, now, 0)
	}
	task, cancel := context.WithTimeout(ctx, 30*time.Second)
	err = s.handleAdmissionFeed(task, row, handle)
	cancel()
	if err != nil {
		logger.Warn("repository reflection deferred", "coordinate", row.Coordinate, "sequence", row.Seq, "error", err)
		return now, s.ledger.DeferAdmissionFeed(ctx, name, row, now.Add(time.Since(started)+time.Second), 1)
	}
	return now, s.ledger.AckAdmissionFeed(ctx, name, row.Seq)
}
