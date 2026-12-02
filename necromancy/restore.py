# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
from ldap3 import Connection, MODIFY_DELETE, MODIFY_REPLACE, MODIFY_ADD, BASE
from .adrb import SHOW_DELETED


def restore_object(conn: Connection, deleted_dn: str, target_dn: str) -> tuple[bool, str]:
    conn.modify(
        deleted_dn,
        {
            'isDeleted': [(MODIFY_DELETE, [])],
            'distinguishedName': [(MODIFY_REPLACE, [target_dn])],
        },
        controls=SHOW_DELETED,
    )
    ok = conn.result['result'] == 0
    return ok, conn.result.get('description', '')


def restore_group_with_members(
    conn: Connection,
    deleted_dn: str,
    target_dn: str,
    preserved_members: list[str],
) -> tuple[bool, list[str], list[str]]:
    ok, desc = restore_object(conn, deleted_dn, target_dn)
    if not ok:
        return False, [], []

    restored_members = []
    missing_members = []

    for member_dn in preserved_members:
        conn.search(
            search_base=member_dn,
            search_filter='(objectClass=*)',
            search_scope=BASE,
            attributes=['distinguishedName'],
        )
        if conn.entries:
            restored_members.append(member_dn)
        else:
            missing_members.append(member_dn)

    if restored_members:
        conn.modify(target_dn, {'member': [(MODIFY_ADD, restored_members)]})

    return True, restored_members, missing_members
