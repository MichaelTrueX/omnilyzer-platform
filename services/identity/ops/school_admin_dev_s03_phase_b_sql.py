"""File: services/identity/ops/school_admin_dev_s03_phase_b_sql.py
Purpose: Render the bounded first Phase B admission transaction for review.
Related: S03 PR389 s03_admin_dev_transport.py and the M01 operations guide.

This module generates SQL only. A future local operator must independently
verify the signed inputs, declaration provenance, owner approval and target.
"""

from datetime import datetime, timezone
import re
from uuid import UUID


# Section: Exact synthetic fixture IDs from the proposed Phase B scope.
ISSUER = "https://truexdevelopment.tail52e570.ts.net/realms/omnilyzer-school-admin-dev"
ORG = "a3000000-0000-4000-8000-000000000001"
PROGRAM = "c3000000-0000-4000-8000-000000000001"
ACTORS = {
    "author": (93001, "b3000000-0000-4000-8000-000000000001", "63000000-0000-4000-8000-000000000001"),
    "reviewer": (93002, "b3000000-0000-4000-8000-000000000002", "63000000-0000-4000-8000-000000000002"),
}


def literal(value):
    """Quote one already validated string for PostgreSQL with standard strings."""
    return "'" + value.replace("'", "''") + "'"


def declaration_record(entry):
    """Normalize one timestamp and digest from the separately attested declaration."""
    if not isinstance(entry, dict) or set(entry) != {"declared_at", "evidence_sha256"}:
        raise ValueError("exact adult declaration evidence is required")
    declared_at = datetime.fromisoformat(entry["declared_at"])
    if declared_at.tzinfo is None:
        raise ValueError("adult declaration timestamp must include a time zone")
    digest = entry["evidence_sha256"]
    if not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest):
        raise ValueError("adult declaration digest is invalid")
    return declared_at.astimezone(timezone.utc).isoformat(), "m01-synthetic-declaration-sha256:" + digest


def inventory_sql():
    """Require only the scoped admissions plus the existing Phase A key."""
    counts = {
        ("public", "users"): 2,
        ("public", "valoria_organizations"): 1,
        ("public", "valoria_memberships"): 2,
        ("public", "valoria_programs"): 1,
        ("public", "sumlaude_curriculum_api_keys"): 1,
        ("sumlaude_private", "school_admin_identity_links"): 2,
    }
    branches = "\n".join(
        f"WHEN t.nspname={literal(schema)} AND t.relname={literal(table)} THEN {n}"
        for (schema, table), n in counts.items()
    )
    return f"""
DO $inventory$
DECLARE t record; n bigint; want bigint; total int:=0;
BEGIN
 FOR t IN SELECT n.nspname,c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
          WHERE n.nspname IN ('public','sumlaude_private') AND c.relkind IN ('r','p')
          ORDER BY 1,2 LOOP
  EXECUTE format('SELECT count(*) FROM %I.%I',t.nspname,t.relname) INTO n;
  want:=CASE {branches} ELSE 0 END;
  IF n<>want THEN RAISE EXCEPTION 'M01_PHASE_B_TABLE_INVENTORY_HOLD %',t.relname; END IF;
  total:=total+1;
 END LOOP;
 IF total<>60 THEN RAISE EXCEPTION 'M01_PHASE_B_TABLES_HOLD'; END IF;
END $inventory$;
"""


def transaction(transport, identity, subjects, declarations):
    """Use the tested Phase A locked guard and add only two distinct scoped links."""
    if set(subjects) != set(ACTORS) | {"unbound"} or set(declarations) != set(ACTORS):
        raise ValueError("two admitted and one unbound synthetic identity required")
    if any(not isinstance(value, str) or str(UUID(value)) != value for value in subjects.values()):
        raise ValueError("expected normalized provider UUIDs")
    if len(set(subjects.values())) != 3:
        raise ValueError("synthetic provider IDs must be distinct")
    evidence = {role: declaration_record(value) for role, value in declarations.items()}
    if len({ref for _, ref in evidence.values()}) != len(ACTORS):
        raise ValueError("each synthetic declaration requires its own evidence")

    checks = "\n".join(
        f" IF {literal(when)}::timestamptz > clock_timestamp() OR "
        f"{literal(when)}::timestamptz < clock_timestamp()-interval '24 hours' THEN\n"
        "  RAISE EXCEPTION 'M01_PHASE_B_DECLARATION_TIME_HOLD'; END IF;"
        for when, _ in evidence.values()
    )
    users = ",\n".join(
        f" ({actor},'phase-b-{role}@example.invalid','OIDC_ONLY_SYNTHETIC',true,true,'active')"
        for role, (actor, _, _) in ACTORS.items()
    )
    memberships = ",\n".join(
        f" ('{membership}','{ORG}',{actor},'organization_admin','active')"
        for actor, membership, _ in ACTORS.values()
    )
    bindings = ",\n".join(
        f" ('{link}',{actor},'{ISSUER}',{literal(subjects[role])},'declared_adult',"
        f"{literal(evidence[role][0])}::timestamptz,{literal(evidence[role][1])},"
        "transaction_timestamp()+interval '24 hours')"
        for role, (actor, _, link) in ACTORS.items()
    )
    return (
        "\\set ON_ERROR_STOP on\n"
        + transport.TX
        + transport.state_sql("provisioned", identity)
        + transport.LOCKS
        + transport.state_sql("provisioned", identity)
        + f"""
SET LOCAL standard_conforming_strings=on;
DO $declaration_time$ BEGIN
{checks}
END $declaration_time$;
INSERT INTO public.users(id,email,password_hash,is_active,email_verified,account_status) VALUES
{users};
INSERT INTO public.valoria_organizations(id,code,display_name,organization_type,status) VALUES
 ('{ORG}','phase-b-qa-a','QA ONLY school A','school','active');
INSERT INTO public.valoria_programs(id,organization_id,code,name,program_type,experience_profile,status) VALUES
 ('{PROGRAM}','{ORG}','phase-b-qa-a','QA ONLY program A','academic','standard','active');
INSERT INTO public.valoria_memberships(id,organization_id,user_id,role,status) VALUES
{memberships};
INSERT INTO sumlaude_private.school_admin_identity_links
 (id,actor,issuer,subject,adult_status,adult_declared_at,evidence_ref,expires_at) VALUES
{bindings};
DO $scope_readback$ BEGIN
 IF EXISTS(SELECT 1 FROM sumlaude_private.school_admin_identity_links
           WHERE subject={literal(subjects["unbound"])})
   OR (SELECT count(*) FROM sumlaude_private.school_admin_identity_links
       WHERE issuer='{ISSUER}' AND adult_status='declared_adult'
         AND expires_at<=transaction_timestamp()+interval '24 hours')<>2
   OR (SELECT count(*) FROM public.valoria_memberships
       WHERE organization_id='{ORG}' AND user_id IN (93001,93002)
         AND role='organization_admin' AND status='active')<>2
   OR NOT EXISTS(SELECT 1 FROM public.valoria_programs
                WHERE id='{PROGRAM}' AND organization_id='{ORG}' AND status='active')
 THEN RAISE EXCEPTION 'M01_PHASE_B_BINDING_READBACK_HOLD'; END IF;
END $scope_readback$;
"""
        + inventory_sql()
        + "COMMIT;\n\\echo M01_PHASE_B_SCOPED_BINDING_COMMIT\n"
    )
