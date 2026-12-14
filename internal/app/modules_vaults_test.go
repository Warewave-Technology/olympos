package app

import (
	"context"
	"errors"
	"testing"
)

// The change-request maintenance tick runs every step even when an earlier
// one fails, and reports every failure.
func TestRunAllRunsEveryStep(t *testing.T) {
	errExpire, errReconcile := errors.New("expire"), errors.New("reconcile")
	var ran []string
	step := func(name string, err error) func(context.Context) error {
		return func(context.Context) error {
			ran = append(ran, name)
			return err
		}
	}
	err := runAll(context.Background(), step("expire", errExpire), step("notify", nil), step("reconcile", errReconcile))
	if len(ran) != 3 || ran[0] != "expire" || ran[1] != "notify" || ran[2] != "reconcile" {
		t.Fatalf("ran %v", ran)
	}
	if !errors.Is(err, errExpire) || !errors.Is(err, errReconcile) {
		t.Fatalf("err %v", err)
	}
	ran = nil
	if err := runAll(context.Background(), step("a", nil), step("b", nil)); err != nil || len(ran) != 2 {
		t.Fatalf("all green: %v %v", err, ran)
	}
}
