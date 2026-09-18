import asyncio
import base64
import hashlib
from unittest import mock

import dns.name
import dns.resolver
import jwcrypto
import pydantic
import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from .utils import build_csr


def test_dns_digest_uses_key_authorization(testclient, account_jwk):
    from acme.challenge import service

    token = 'example-token'
    expected = base64.urlsafe_b64encode(hashlib.sha256(f'{token}.{account_jwk.thumbprint()}'.encode()).digest()).rstrip(b'=').decode()
    assert service.dns_challenge_value(token, account_jwk) == expected


def test_dns_falls_back_to_authoritative_nameservers(testclient, account_jwk):
    from acme.challenge import service

    expected = service.dns_challenge_value('token', account_jwk)

    class Answer:
        canonical_name = dns.name.from_text('_acme-challenge.example.org.')

        def __iter__(self):
            return iter([])

    with (
        mock.patch('acme.challenge.service.dns.asyncresolver.Resolver.resolve', new_callable=mock.AsyncMock, return_value=Answer()) as recursive,
        mock.patch('acme.challenge.service.authoritative_txt_values', new_callable=mock.AsyncMock, return_value={expected}) as authoritative,
    ):
        asyncio.run(service.check_dns_challenge_is_fulfilled(domain='example.org', token='token', jwk=account_jwk))

    recursive.assert_awaited_once()
    authoritative.assert_awaited_once()


def test_dns_accepts_one_matching_txt_record_with_multiple_chunks(testclient, account_jwk):
    from acme.challenge import service

    expected = service.dns_challenge_value('token', account_jwk)
    answer = [mock.Mock(strings=[b'other']), mock.Mock(strings=[expected[:20].encode(), expected[20:].encode()])]
    with mock.patch('acme.challenge.service.dns.asyncresolver.Resolver.resolve', new_callable=mock.AsyncMock, return_value=answer):
        asyncio.run(service.check_dns_challenge_is_fulfilled(domain='example.org', token='token', jwk=account_jwk))


@pytest.mark.parametrize('recursive_result', ['wrong', 'missing'])
def test_dns_rejects_missing_or_wrong_txt_record(testclient, account_jwk, recursive_result):
    from acme.challenge import service
    from acme.exceptions import ACMEException

    answer = mock.Mock(canonical_name=dns.name.from_text('_acme-challenge.example.org.'))
    answer.__iter__ = mock.Mock(return_value=iter([mock.Mock(strings=[b'wrong-value'])]))
    result = answer if recursive_result == 'wrong' else dns.resolver.NoAnswer()
    with (
        mock.patch('acme.challenge.service.dns.asyncresolver.Resolver.resolve', new_callable=mock.AsyncMock) as recursive,
        mock.patch('acme.challenge.service.authoritative_txt_values', new_callable=mock.AsyncMock, return_value=set()),
        mock.patch('acme.challenge.service.asyncio.sleep', new_callable=mock.AsyncMock),
    ):
        if isinstance(result, Exception):
            recursive.side_effect = result
        else:
            recursive.return_value = result
        with pytest.raises(ACMEException) as error:
            asyncio.run(service.check_dns_challenge_is_fulfilled(domain='example.org', token='token', jwk=account_jwk))
    assert error.value.exc_type == 'dns'


def test_dns_and_http_challenges_are_offered(signed_request, directory):
    response = signed_request(directory['newAccount'], signed_request.nonce, {})
    account = response.headers['Location']
    response = signed_request(directory['newOrder'], response.headers['Replay-Nonce'], {'identifiers': [{'type': 'dns', 'value': 'dns.example.org'}]}, account)
    authz_url = response.json()['authorizations'][0]
    response = signed_request(authz_url, response.headers['Replay-Nonce'], '', account)
    assert [challenge['type'] for challenge in response.json()['challenges']] == ['http-01', 'dns-01']


def test_wildcard_order_requires_opt_in(signed_request, directory):
    response = signed_request(directory['newAccount'], signed_request.nonce, {})
    account = response.headers['Location']
    with pytest.raises(pydantic.ValidationError):
        signed_request(directory['newOrder'], response.headers['Replay-Nonce'], {'identifiers': [{'type': 'dns', 'value': '*.example.org'}]}, account)


def test_wildcard_dns_challenge_and_certificate(signed_request, directory, monkeypatch):
    from config import settings

    monkeypatch.setattr(settings.acme, 'target_domain_allow_wildcard', True)
    response = signed_request(directory['newAccount'], signed_request.nonce, {})
    account = response.headers['Location']
    response = signed_request(
        directory['newOrder'],
        response.headers['Replay-Nonce'],
        {'identifiers': [{'type': 'dns', 'value': '*.example.org'}, {'type': 'dns', 'value': 'example.org'}]},
        account,
    )
    assert response.status_code == 201
    order_url = response.headers['Location']
    finalize_url = response.json()['finalize']
    for authz_url in response.json()['authorizations']:
        response = signed_request(authz_url, response.headers['Replay-Nonce'], '', account)
        authz = response.json()
        assert authz['identifier']['value'] == 'example.org'
        if authz.get('wildcard'):
            assert [challenge['type'] for challenge in authz['challenges']] == ['dns-01']
        challenge = next(challenge for challenge in authz['challenges'] if challenge['type'] == 'dns-01')
        with mock.patch('acme.challenge.service.check_dns_challenge_is_fulfilled', new_callable=mock.AsyncMock) as check:
            response = signed_request(challenge['url'], response.headers['Replay-Nonce'], {}, account)
            assert response.json()['status'] == 'valid'
            check.assert_awaited_once()
            assert check.await_args.kwargs['domain'] == 'example.org'

    response = signed_request(order_url, response.headers['Replay-Nonce'], '', account)
    assert {identifier['value'] for identifier in response.json()['identifiers']} == {'*.example.org', 'example.org'}
    assert response.json()['status'] == 'ready'

    csr = build_csr(['*.example.org', 'example.org'])
    response = signed_request(finalize_url, response.headers['Replay-Nonce'], {'csr': jwcrypto.common.base64url_encode(csr.public_bytes(Encoding.DER))}, account)
    assert response.json()['status'] == 'valid'
    response = signed_request(response.json()['certificate'], response.headers['Replay-Nonce'], {}, account)
    cert = x509.load_pem_x509_certificate(response.content)
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    assert set(names) == {'*.example.org', 'example.org'}
