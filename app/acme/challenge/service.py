import asyncio
import base64
import hashlib
from typing import Literal

import dns.asyncquery
import dns.asyncresolver
import dns.flags
import dns.message
import dns.name
import dns.rdatatype
import httpx
import jwcrypto.jwk
from fastapi import status

from ..exceptions import ACMEException


async def check_challenge_is_fulfilled(*, domain: str, token: str, jwk: jwcrypto.jwk.JWK, new_nonce: str | None = None):
    for _ in range(3):  # 3x retry
        err: Literal[False] | ACMEException
        try:
            async with httpx.AsyncClient(
                timeout=10,
                # only http 1.0/1.1 is required, not https
                verify=False,  # noqa: S501 (https is intentionally disabled)
                http1=True,
                http2=False,
                # todo: redirects are forbidden for now, but RFC states redirects should be supported
                follow_redirects=False,
                trust_env=False,  # do not load proxy information from env vars
            ) as client:
                res = await client.get(f'http://{domain}:80/.well-known/acme-challenge/{token}')
                if res.status_code == 200 and res.text.rstrip() == f'{token}.{jwk.thumbprint()}':
                    err = False
                else:
                    err = ACMEException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        exctype='incorrectResponse',
                        detail='presented token does not match challenge',
                        new_nonce=new_nonce,
                    )
        except httpx.ConnectTimeout:
            err = ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='connection', detail='timeout', new_nonce=new_nonce)
        except httpx.ConnectError:
            err = ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='dns', detail='could not resolve address', new_nonce=new_nonce)
        except Exception:
            err = ACMEException(status_code=status.HTTP_400_BAD_REQUEST, exctype='serverInternal', detail='could not validate challenge', new_nonce=new_nonce)
        if err is False:
            return  # check successful
        await asyncio.sleep(3)
    raise err  # type: ignore[misc]


def dns_challenge_value(token: str, jwk: jwcrypto.jwk.JWK) -> str:
    key_authorization = f'{token}.{jwk.thumbprint()}'.encode('ascii')
    return base64.urlsafe_b64encode(hashlib.sha256(key_authorization).digest()).rstrip(b'=').decode('ascii')


def txt_values(answer) -> set[str]:
    return {b''.join(record.strings).decode('ascii', errors='replace') for record in answer}


async def authoritative_txt_values(name: dns.name.Name, resolver: dns.asyncresolver.Resolver) -> set[str]:
    """Find the closest zone's nameservers, then ask them without recursion."""
    zone = name
    while zone != dns.name.root:
        try:
            nameservers = await resolver.resolve(zone, 'NS', lifetime=3)
            break
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            zone = zone.parent()
    else:
        return set()

    query = dns.message.make_query(name, dns.rdatatype.TXT)
    query.flags &= ~dns.flags.RD
    values: set[str] = set()
    for nameserver in list(nameservers)[:5]:
        try:
            addresses = await resolver.resolve_name(nameserver.target, lifetime=3)
            for address in list(addresses)[:2]:
                response, _ = await dns.asyncquery.udp_with_fallback(query, address.address, timeout=3)
                if response.flags & dns.flags.AA and response.rcode() == 0:
                    values.update(b''.join(record.strings).decode('ascii', errors='replace') for rrset in response.answer if rrset.rdtype == dns.rdatatype.TXT for record in rrset)
        except (dns.exception.DNSException, OSError):
            continue
    return values


async def check_dns_challenge_is_fulfilled(*, domain: str, token: str, jwk: jwcrypto.jwk.JWK, new_nonce: str | None = None):
    expected = dns_challenge_value(token, jwk)
    name = dns.name.from_text(f'_acme-challenge.{domain}.')
    resolver = dns.asyncresolver.Resolver()
    for attempt in range(3):
        try:
            answer = await resolver.resolve(name, 'TXT', lifetime=3)
            if expected in txt_values(answer):
                return
            canonical_name = answer.canonical_name
        except (dns.exception.DNSException, OSError):
            canonical_name = name
            try:
                cname = await resolver.resolve(name, 'CNAME', lifetime=3)
                canonical_name = cname[0].target
            except (dns.exception.DNSException, OSError):
                pass
        try:
            if expected in await asyncio.wait_for(authoritative_txt_values(canonical_name, resolver), timeout=10):
                return
        except (dns.exception.DNSException, OSError, TimeoutError):
            pass
        if attempt < 2:
            await asyncio.sleep(3)
    raise ACMEException(
        status_code=status.HTTP_400_BAD_REQUEST,
        exctype='dns',
        detail='expected DNS-01 TXT record was not found',
        new_nonce=new_nonce,
    )
