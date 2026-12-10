// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package echofp

import "testing"

func TestLabel(t *testing.T) {
	if got := Label("  bug  ", false); got != "apply\x00bug" {
		t.Errorf("apply fingerprint = %q", got)
	}
	if got := Label("  bug  ", true); got != "remove\x00bug" {
		t.Errorf("remove fingerprint = %q", got)
	}
}
