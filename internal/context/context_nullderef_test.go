package context

import (
	"testing"
)

// TestGetAusfUeContext_NoLongerPanicsOnUnknownRef verifies the fix for GHSA-4jrw-92fg-4jwx (SECONDARY).
//
// Previously, GetAusfUeContext called UePool.Load(ref), discarded the `ok`
// boolean, and immediately performed a type assertion: context.(*AusfUeContext).
// When ref did not exist in the pool, Load returned (nil, false) and the type
// assertion panicked — crashing the AUSF service.
//
// After the fix, GetAusfUeContext checks the `ok` value and returns nil when
// the ref is not found, preventing the panic.
//
// HOW TO RUN:
//
//	go test -v -run TestGetAusfUeContext_NoLongerPanicsOnUnknownRef ./internal/context/
//
// EXPECTED OUTPUT (AFTER FIX):
//
//	The test passes without any panic; GetAusfUeContext returns nil.
//
// EXPECTED OUTPUT (BEFORE FIX):
//
//	The test would fail because GetAusfUeContext panicked on the nil type assertion.
func TestGetAusfUeContext_NoLongerPanicsOnUnknownRef(t *testing.T) {
	unknownRef := "imsi-999990000000001"
	if CheckIfAusfUeContextExists(unknownRef) {
		t.Fatal("precondition failed: ref should not exist in UePool")
	}

	defer func() {
		r := recover()
		if r != nil {
			t.Fatalf("VULNERABILITY STILL PRESENT: GetAusfUeContext panicked on unknown ref: %v", r)
		}
	}()

	result := GetAusfUeContext(unknownRef)
	if result != nil {
		t.Fatal("expected nil return for unknown ref, got non-nil")
	}
	t.Log("CONFIRMED FIX: GetAusfUeContext returned nil without panicking")
}

// TestGetSupiFromSuciSupiMap_NoLongerPanicsOnUnknownRef verifies the fix for the related null-deref.
//
// Previously, GetSupiFromSuciSupiMap called suciSupiMap.Load(ref), discarded
// the `ok` boolean, and did val.(*SuciSupiMap). When ref was absent, val was
// nil and the type assertion panicked.
//
// This function is called from UeAuthPostRequestProcedure inside the resync
// path. After the fix, GetSupiFromSuciSupiMap checks the `ok` value and
// returns an empty string when the ref is not found, preventing the panic.
//
// HOW TO RUN:
//
//	go test -v -run TestGetSupiFromSuciSupiMap_NoLongerPanicsOnUnknownRef ./internal/context/
//
// EXPECTED OUTPUT (AFTER FIX):
//
//	The test passes without any panic; GetSupiFromSuciSupiMap returns "".
//
// EXPECTED OUTPUT (BEFORE FIX):
//
//	The test would fail because GetSupiFromSuciSupiMap panicked on the nil type assertion.
func TestGetSupiFromSuciSupiMap_NoLongerPanicsOnUnknownRef(t *testing.T) {
	unknownRef := "suci-0-999-99-0000-0-0-0-0000000000"
	if CheckIfSuciSupiPairExists(unknownRef) {
		t.Fatal("precondition failed: ref should not exist in suciSupiMap")
	}

	defer func() {
		r := recover()
		if r != nil {
			t.Fatalf("VULNERABILITY STILL PRESENT: GetSupiFromSuciSupiMap panicked on unknown ref: %v", r)
		}
	}()

	result := GetSupiFromSuciSupiMap(unknownRef)
	if result != "" {
		t.Fatalf("expected empty string for unknown ref, got %q", result)
	}
	t.Log("CONFIRMED FIX: GetSupiFromSuciSupiMap returned empty string without panicking")
}
