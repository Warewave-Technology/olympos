//go:build !race

package nats

// slow scales the time bounds of the tests (race_on_test.go).
const slow = 1
