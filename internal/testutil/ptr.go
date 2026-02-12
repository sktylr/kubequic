package testutil

// Ptr provides an inline method for accessing the address of an immediate
// value.
func Ptr[T any](t T) *T {
	return &t
}
