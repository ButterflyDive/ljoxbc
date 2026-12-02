# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
from ldap3 import Connection, Server, NTLM, SASL, GSSAPI, DSA


def connect(
    host: str,
    domain: str,
    username: str | None,
    password: str | None,
    hashes: str | None,
    use_kerberos: bool = False,
    no_pass: bool = False,
) -> Connection:
    server = Server(host, get_info=DSA)

    if use_kerberos:
        conn = Connection(
            server,
            authentication=SASL,
            sasl_mechanism=GSSAPI,
            auto_bind=False,
            check_names=False,
        )
    elif hashes:
        parts = hashes.split(':')
        lm = parts[0] if len(parts) > 1 else 'aad3b435b51404eeaad3b435b51404ee'
        nt = parts[-1]
        conn = Connection(
            server,
            user=f'{domain}\\{username}',
            password=f'{lm}:{nt}',
            authentication=NTLM,
            auto_bind=False,
            check_names=False,
        )
    else:
        conn = Connection(
            server,
            user=f'{domain}\\{username}',
            password=password or '',
            authentication=NTLM,
            auto_bind=False,
            check_names=False,
        )

    if not conn.bind():
        raise ConnectionError(f'LDAP bind failed: {conn.result["description"]}')

    return conn


def get_base_dn(conn: Connection) -> str:
    return conn.server.info.other['defaultNamingContext'][0]
