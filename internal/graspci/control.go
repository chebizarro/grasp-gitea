// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package graspci

import (
	"context"

	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/store"
)

type StandingHistory interface {
	StandingControls(context.Context, string, func(store.ParityCIControl) bool) error
}

// StandingRequest selects from one immutable history snapshot using current
// authority. The sets must be captured for the exact repository perspective;
// accepted request history itself never grants authority.
func StandingRequest(ctx context.Context, history StandingHistory, coordinate string, maintainers, additionalRequesters map[string]bool) (store.ParityCIControl, bool, error) {
	stopped := make(map[string]bool)
	var request store.ParityCIControl
	err := history.StandingControls(ctx, coordinate, func(c store.ParityCIControl) bool {
		switch c.Kind {
		case int(wire.ServiceStop):
			if maintainers[c.Author] {
				return false
			}
			stopped[c.Author] = true
		case int(wire.ServiceRequest):
			if !stopped[c.Author] && (maintainers[c.Author] || additionalRequesters[c.Author]) {
				request = c
				return false
			}
		}
		return true
	})
	if err != nil {
		return store.ParityCIControl{}, false, err
	}
	return request, request.EventID != "", nil
}
