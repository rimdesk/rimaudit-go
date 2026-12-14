package rimaudit

import (
	"testing"

	commonv1 "buf.build/gen/go/rimdesk/common/protocolbuffers/go/rimdesk/common/v1"
	"github.com/rimdesk/rimcore-go/rimcore"
)

func TestAuditActorIgnoresRealmRoles(t *testing.T) {
	claims := &rimcore.UserAuthClaims{Id: "u1", PreferredUsername: "ada", RealmAccess: rimcore.RealmAccess{Roles: []string{"system:business_admin"}}}
	actor := auditActor(claims)
	if actor.GetId() != "u1" || actor.GetRole() != "" || actor.GetType() != commonv1.ActorType_ACTOR_TYPE_USER {
		t.Fatalf("unexpected actor %+v", actor)
	}
}

func TestAuditActorServiceAccountIsSystem(t *testing.T) {
	actor := auditActor(&rimcore.UserAuthClaims{Id: "s1", PreferredUsername: "service-account-tenant"})
	if actor.GetType() != commonv1.ActorType_ACTOR_TYPE_SYSTEM {
		t.Fatalf("expected system actor, got %v", actor.GetType())
	}
}

func TestAuditActorWithoutClaims(t *testing.T) {
	if actor := auditActor(nil); actor.GetId() != "" {
		t.Fatalf("expected empty actor, got %+v", actor)
	}
}
