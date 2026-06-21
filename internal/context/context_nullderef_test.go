package context

import (
	"testing"
)

// TestGetAusfUeContext_PanicOnUnknownRef demonstrates GHSA-4jrw-92fg-4jwx (SECONDARY).
//
// GetAusfUeContext calls UePool.Load(ref), discards the `ok` boolean, and
// immediately performs a type assertion: context.(*AusfUeContext). When ref
// does not exist in the pool the Load returns (nil, false), so the type
// assertion dereferences a nil interface and panics — crashing the AUSF service.
//
// The safe variant CheckIfAusfUeContextExists correctly returns false for
// unknown refs, confirming the unsafe path in GetAusfUeContext.
//
// HOW TO RUN:
//
//	go test -v -run TestGetAusfUeContext_PanicOnUnknownRef ./internal/context/
//
// EXPECTED OUTPUT:
//
//	The test recovers a panic proving the nil-pointer dereference.
func TestGetAusfUeContext_PanicOnUnknownRef(t *testing.T) {
	// Ensure the ref is NOT in the pool.
	unknownRef := "imsi-999990000000001"
	if CheckIfAusfUeContextExists(unknownRef) {
		t.Fatal("precondition failed: ref should not exist in UePool")
	}

	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("expected panic from nil type assertion in GetAusfUeContext, but none occurred")
		}
		t.Logf("CONFIRMED VULNERABILITY: GetAusfUeContext panicked on unknown ref: %v", r)
	}()

	// This MUST panic because the UePool does not contain unknownRef.
	// Internally: context, _ := ausfContext.UePool.Load(ref)
	//             ausfUeContext := context.(*AusfUeContext)  // nil type assertion → panic
	_ = GetAusfUeContext(unknownRef)
}

// TestGetSupiFromSuciSupiMap_PanicOnUnknownRef demonstrates a related null-deref.
//
// GetSupiFromSuciSupiMap calls suciSupiMap.Load(ref), discards the `ok`
// boolean, and does val.(*SuciSupiMap). When ref is absent, val is nil and the
// type assertion panics.
//
// This function is called from UeAuthPostRequestProcedure (line 253 at the
// vulnerable commit) inside the resync path WITHOUT a prior existence check,
// meaning any attacker-supplied resync request with an unknown SUCI triggers
// this panic.
//
// HOW TO RUN:
//
//	go test -v -run TestGetSupiFromSuciSupiMap_PanicOnUnknownRef ./internal/context/
//
// EXPECTED OUTPUT:
//
//	The test recovers a panic proving the nil-pointer dereference.
func TestGetSupiFromSuciSupiMap_PanicOnUnknownRef(t *testing.T) {
	unknownRef := "suci-0-999-99-0000-0-0-0-0000000000"
	if CheckIfSuciSupiPairExists(unknownRef) {
		t.Fatal("precondition failed: ref should not exist in suciSupiMap")
	}

	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("expected panic from nil type assertion in GetSupiFromSuciSupiMap, but none occurred")
		}
		t.Logf("CONFIRMED VULNERABILITY: GetSupiFromSuciSupiMap panicked on unknown ref: %v", r)
	}()

	// This MUST panic because suciSupiMap does not contain unknownRef.
	// Internally: val, _ := ausfContext.suciSupiMap.Load(ref)
	//             suciSupiMap := val.(*SuciSupiMap)  // nil type assertion → panic
	_ = GetSupiFromSuciSupiMap(unknownRef)
}
