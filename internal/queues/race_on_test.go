//go:build race

package queues_test

// raceOn: the tests run with the race detector, which slows decoding about
// tenfold; the heap measurements then run only their worst cases.
const raceOn = true
