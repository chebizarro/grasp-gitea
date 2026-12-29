package main

import (
	"reflect"
	"testing"
)

func TestMergeBotPushUpdates(t *testing.T) {
	task := pushUpdate{refName: "refs/heads/task/42"}
	main := pushUpdate{refName: "refs/heads/main"}
	other := pushUpdate{refName: "refs/heads/other"}
	for _, tt := range []struct {
		name, protected string
		input, want     []pushUpdate
		reject          bool
	}{
		{"disabled", "", []pushUpdate{task, main}, []pushUpdate{task, main}, false},
		{"task-only", main.refName, []pushUpdate{task}, []pushUpdate{}, false},
		{"mixed ordinary", main.refName, []pushUpdate{task, other}, []pushUpdate{other}, false},
		{"mixed protected", main.refName, []pushUpdate{task, main}, nil, true},
		{"protected deletion", main.refName, []pushUpdate{{refName: main.refName, newSHA: zeroSHA}}, nil, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := mergeBotPushUpdates(tt.input, tt.protected)
			if (err != nil) != tt.reject || !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %v, %v; want %v, reject=%v", got, err, tt.want, tt.reject)
			}
		})
	}
}
