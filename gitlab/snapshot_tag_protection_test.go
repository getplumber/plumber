package gitlab

import (
	"testing"

	"github.com/getplumber/plumber/internal/platform"
)

// The tag_protection lane served and not degraded is authoritative: the
// projection is Known and carries the tags, the truncation flag and the role
// create levels BuildTagProtection reads.
func TestTagProtectionFromSnapshotServedLane(t *testing.T) {
	run := engagedRun(&platform.SnapshotData{
		SchemaVersion: platform.SnapshotSchemaV2,
		TagProtection: &platform.SnapshotTagProtection{
			Tags:          []string{"v1.0.0", "v1.1.0"},
			TagsTruncated: true,
			Protections: []platform.SnapshotTagProtectionRule{{
				Name: "v*",
				CreateAccessLevels: []platform.SnapshotTagCreateAccessLevel{
					{AccessLevel: 30, AccessLevelDescription: "Developers + Maintainers"},
				},
			}},
		},
	})
	data, served := TagProtectionFromSnapshot(run)
	if !served || data == nil {
		t.Fatal("expected the tag_protection lane to be served")
	}
	if !data.Known || !data.TagsTruncated || len(data.Tags) != 2 || data.Tags[1] != "v1.1.0" {
		t.Fatalf("data = %+v", data)
	}
	if len(data.Protections) != 1 || data.Protections[0].Name != "v*" ||
		len(data.Protections[0].CreateAccessLevels) != 1 ||
		data.Protections[0].CreateAccessLevels[0] != (BranchProtectionAccessLevel{AccessLevel: 30, AccessLevelDescription: "Developers + Maintainers"}) {
		t.Fatalf("protections = %+v", data.Protections)
	}
	// The lane feeds the existing projection unchanged: a Developer create
	// level leaves creation unrestricted.
	if got := BuildTagProtection(data); got == nil || !got.Known || len(got.Rules) != 1 || got.Rules[0].RestrictsCreation {
		t.Fatalf("projection = %+v", got)
	}
}

// Empty lists are a determined answer, not an absent lane.
func TestTagProtectionFromSnapshotEmptyListsAreServed(t *testing.T) {
	run := engagedRun(&platform.SnapshotData{
		SchemaVersion: platform.SnapshotSchemaV2,
		TagProtection: &platform.SnapshotTagProtection{Tags: []string{}, Protections: []platform.SnapshotTagProtectionRule{}},
	})
	data, served := TagProtectionFromSnapshot(run)
	if !served || data == nil || !data.Known {
		t.Fatalf("empty lists must be served as Known: served=%v data=%+v", served, data)
	}
	if len(data.Tags) != 0 || len(data.Protections) != 0 {
		t.Fatalf("data = %+v", data)
	}
}

// A degraded lane says the platform could not collect it, even when a stale
// value is present: nothing is served.
func TestTagProtectionFromSnapshotDegradedIsNotServed(t *testing.T) {
	run := engagedRun(&platform.SnapshotData{
		SchemaVersion:  platform.SnapshotSchemaV2,
		TagProtection:  &platform.SnapshotTagProtection{},
		DegradedFields: []string{platform.DegradedFieldTagProtection},
	})
	if data, served := TagProtectionFromSnapshot(run); served || data != nil {
		t.Fatalf("a degraded lane must not be served: served=%v data=%+v", served, data)
	}
}

// An older platform never sends the lane; standalone mode (nil run) and a
// snapshot with no data are not served either.
func TestTagProtectionFromSnapshotAbsentLaneIsNotServed(t *testing.T) {
	run := engagedRun(&platform.SnapshotData{SchemaVersion: platform.SnapshotSchemaV2})
	if data, served := TagProtectionFromSnapshot(run); served || data != nil {
		t.Fatal("an absent lane must not be served")
	}
	if _, served := TagProtectionFromSnapshot(nil); served {
		t.Fatal("standalone mode (nil run) must not be served")
	}
	if _, served := TagProtectionFromSnapshot(engagedRun(nil)); served {
		t.Fatal("a snapshot with no data must not be served")
	}
}
