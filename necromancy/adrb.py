# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
from ldap3 import Connection, BASE, LEVEL
from .sid import decode_sid

SHOW_DELETED = [('1.2.840.113556.1.4.417', True, None)]

# '*' returns all non-operational attributes; AD-specific attrs like whenDeleted,
# sIDHistory, msDS-* are included. Bypasses ldap3 client-side schema validation.
_DELETED_ATTRS = ['*']

_STANDARD_ATTRS = {
    # Core identity
    'objectClass', 'objectGUID', 'objectSid', 'objectCategory',
    'distinguishedName', 'name', 'cn', 'instanceType',
    'sAMAccountType', 'sAMAccountName', 'userPrincipalName',
    'displayName', 'givenName', 'sn', 'initials',
    # Timestamps & replication metadata
    'whenCreated', 'whenChanged', 'whenDeleted',
    'uSNCreated', 'uSNChanged', 'dSCorePropagationData', 'replPropertyMetaData',
    # Logon / password metadata
    'lastLogon', 'lastLogonTimestamp', 'pwdLastSet',
    'badPwdCount', 'badPasswordTime', 'logonCount', 'accountExpires', 'lockoutTime',
    # Deletion
    'isDeleted', 'isRecycled', 'lastKnownParent',
    # Security & admin
    'nTSecurityDescriptor', 'systemFlags',
    'isCriticalSystemObject', 'showInAdvancedViewOnly',
    'codePage', 'countryCode', 'primaryGroupID',
    # Group
    'member', 'memberOf', 'groupType',
    # Kerberos & delegation
    'userAccountControl', 'servicePrincipalName',
    'msDS-SupportedEncryptionTypes', 'msDS-AllowedToDelegateTo',
    'msDS-AllowedToActOnBehalfOfOtherIdentity', 'msDS-KeyCredentialLink',
    # SID history & gMSA
    'sIDHistory', 'msDS-ManagedPasswordId',
    'msDS-ManagedPasswordInterval', 'msDS-GroupMSAMembership',
    # Computer-specific
    'dNSHostName', 'operatingSystem', 'operatingSystemVersion',
    'operatingSystemServicePack', 'serverReferenceBL', 'rIDSetReferences',
    # Already captured and displayed separately
    'description', 'info',
    # Commonly seen but noise
    'lastLogoff', 'msDS-LastKnownRDN', 'localPolicyFlags',
    'profilePath', 'scriptPath', 'homeDirectory', 'homeDrive',
}

_CLASS_LABEL = {
    'computer': 'computer',                  # before 'user' — computer extends user in AD schema
    'msDS-GroupManagedServiceAccount': 'gMSA',
    'user': 'user',
    'group': 'group',
}

UAC_TRUSTED_TO_AUTH = 0x1000000


def check_adrb_enabled(conn: Connection, base_dn: str) -> bool:
    feature_dn = (
        f'CN=Recycle Bin Feature,CN=Optional Features,'
        f'CN=Directory Service,CN=Windows NT,CN=Services,'
        f'CN=Configuration,{base_dn}'
    )
    conn.search(
        search_base=feature_dn,
        search_filter='(objectClass=*)',
        search_scope=BASE,
        attributes=['msDS-EnabledFeatureBL'],
        controls=SHOW_DELETED,
    )
    if not conn.entries:
        return False
    entry = conn.entries[0]
    return bool(entry['msDS-EnabledFeatureBL'].values) if 'msDS-EnabledFeatureBL' in entry else False


def check_deleted_objects_access(conn: Connection, base_dn: str) -> bool:
    # AD silently returns 0 entries (not error 50) for non-admins on Deleted Objects.
    # When ADRB has objects: only admins get results.
    # When ADRB is empty: both admins and non-admins get success+0 entries — ambiguous.
    # Resolution: if we get entries, user is privileged. If we get success+0, fall back
    # to transitive group membership check (IN_CHAIN rule) for DA/EA/Administrators.
    from ldap3 import SUBTREE as _SUBTREE
    conn.search(
        search_base=f'CN=Deleted Objects,{base_dn}',
        search_filter='(isDeleted=TRUE)',
        search_scope=LEVEL,
        attributes=['sAMAccountName'],
        controls=SHOW_DELETED,
    )
    if conn.result['result'] != 0:
        return False
    if conn.entries:
        return True

    # ADRB is empty — use LDAP in-chain rule to check privileged group membership
    username = ''
    if conn.user:
        username = conn.user.split('\\')[-1] if '\\' in conn.user else conn.user
    if not username:
        return False

    da_dn    = f'CN=Domain Admins,CN=Users,{base_dn}'
    ea_dn    = f'CN=Enterprise Admins,CN=Users,{base_dn}'
    admin_dn = f'CN=Administrators,CN=Builtin,{base_dn}'
    chain    = '1.2.840.113556.1.4.1941'   # LDAP_MATCHING_RULE_IN_CHAIN

    f = (f'(&(sAMAccountName={username})'
         f'(|(memberOf:{chain}:={da_dn})'
         f'(memberOf:{chain}:={ea_dn})'
         f'(memberOf:{chain}:={admin_dn})))')
    conn.search(base_dn, f, _SUBTREE, attributes=['sAMAccountName'])
    return bool(conn.entries)


def _decode_sid_safe(raw: bytes) -> str:
    try:
        return decode_sid(raw)
    except Exception:
        return ''


def _parse_deleted_dn(dn: str) -> tuple[str, str]:
    first = dn.split(',')[0]  # e.g. "CN=svc_legacy\0ADEL:some-guid"
    if '\x0aDEL:' in first:
        cn_part, del_part = first.split('\x0aDEL:', 1)
    elif '\\0ADEL:' in first:
        cn_part, del_part = first.split('\\0ADEL:', 1)
    else:
        cn_part, del_part = first, ''
    cn = cn_part.removeprefix('CN=')
    return cn, del_part


def list_deleted_objects(conn: Connection, base_dn: str) -> list[dict]:
    conn.search(
        search_base=f'CN=Deleted Objects,{base_dn}',
        search_filter='(isDeleted=TRUE)',
        search_scope=LEVEL,
        attributes=_DELETED_ATTRS,
        controls=SHOW_DELETED,
    )

    results = []
    for entry in conn.entries:
        classes = [str(c) for c in entry['objectClass'].values]
        if 'container' in classes:
            continue

        obj_type = next(
            (_CLASS_LABEL[c] for c in _CLASS_LABEL if c in classes),
            'unknown',
        )
        # Fallback: deleted gMSAs appear as 'user' (gMSA is a user subclass)
        if obj_type != 'gMSA' and 'msDS-ManagedPasswordId' in entry:
            obj_type = 'gMSA'

        sid_history = []
        if 'sIDHistory' in entry:
            for raw in entry['sIDHistory'].raw_values:
                try:
                    sid_history.append(decode_sid(raw))
                except Exception:
                    pass

        uac = 0
        if 'userAccountControl' in entry and entry['userAccountControl'].value:
            try:
                uac = int(entry['userAccountControl'].value)
            except (TypeError, ValueError):
                pass

        dn = str(entry.entry_dn)
        cn, del_guid = _parse_deleted_dn(dn)

        custom_attrs = {}
        for attr_name in entry.entry_attributes:
            if attr_name in _STANDARD_ATTRS:
                continue
            val = entry[attr_name].value
            if val is None:
                continue
            if isinstance(val, bytes):
                continue
            if isinstance(val, list):
                val = [v for v in val if not isinstance(v, bytes)]
                if not val:
                    continue
                val = val[0] if len(val) == 1 else val
            str_val = str(val).strip()
            if str_val and str_val != '[]':
                custom_attrs[attr_name] = str_val

        results.append({
            'dn': dn,
            'cn': cn,
            'del_guid': del_guid,
            'sam': str(entry['sAMAccountName'].value) if 'sAMAccountName' in entry else '',
            'type': obj_type,
            'when_deleted': str(entry['whenDeleted'].value) if 'whenDeleted' in entry else '',
            'sid': _decode_sid_safe(entry['objectSid'].raw_values[0]) if 'objectSid' in entry and entry['objectSid'].raw_values else '',
            'sid_history': sid_history,
            'spns': list(entry['servicePrincipalName'].values) if 'servicePrincipalName' in entry else [],
            'delegate_to': list(entry['msDS-AllowedToDelegateTo'].values) if 'msDS-AllowedToDelegateTo' in entry else [],
            'members': list(entry['member'].values) if 'member' in entry else [],
            'trusted_to_auth': bool(uac & UAC_TRUSTED_TO_AUTH),
            'last_known_parent': str(entry['lastKnownParent'].value) if 'lastKnownParent' in entry else '',
            'has_gmsa_pwd_id': bool(entry['msDS-ManagedPasswordId'].value) if 'msDS-ManagedPasswordId' in entry else False,
            'gmsa_pwd_id_raw': entry['msDS-ManagedPasswordId'].raw_values[0] if 'msDS-ManagedPasswordId' in entry and entry['msDS-ManagedPasswordId'].raw_values else None,
            'admin_count': int(entry['adminCount'].value) if 'adminCount' in entry and entry['adminCount'].value else 0,
            'description': str(entry['description'].value) if 'description' in entry and entry['description'].value else '',
            'info': str(entry['info'].value) if 'info' in entry and entry['info'].value else '',
            'when_changed': str(entry['whenChanged'].value) if 'whenChanged' in entry else '',
            'custom_attrs': custom_attrs,
        })
    return results
