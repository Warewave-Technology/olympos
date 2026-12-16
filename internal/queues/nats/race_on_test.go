//go:build race

package nats

// slow scales the time bounds of the tests: the race detector makes
// decoding several times slower.
const slow = 6
