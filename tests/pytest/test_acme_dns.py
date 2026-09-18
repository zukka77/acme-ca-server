import asyncio
import base64
import hashlib
from unittest import mock

import dns.exception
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


def test_dns_uses_system_resolver_without_authoritative_fallback(testclient, account_jwk, monkeypatch):
    from acme.challenge import service
    from config import settings

    monkeypatch.setattr(settings.acme, 'dns01_resolvers', None)
    with (
        mock.patch('acme.challenge.service.dns.asyncresolver.Resolver.resolve', new_callable=mock.AsyncMock, side_effect=dns.resolver.NoAnswer()) as resolve,
        mock.patch('acme.challenge.service.asyncio.sleep', new_callable=mock.AsyncMock),
        pytest.raises(service.ACMEException),
    ):
        asyncio.run(service.check_dns_challenge_is_fulfilled(domain='example.org', token='token', jwk=account_jwk))
    assert resolve.await_count == 3
    assert all(call.args[1] == 'TXT' for call in resolve.await_args_list)


def test_dns_accepts_one_matching_txt_record_with_multiple_chunks(testclient, account_jwk, monkeypatch):
    from acme.challenge import service
    from config import settings

    monkeypatch.setattr(settings.acme, 'dns01_resolvers', None)
    expected = service.dns_challenge_value('token', account_jwk)
    answer = [mock.Mock(strings=[b'other']), mock.Mock(strings=[expected[:20].encode(), expected[20:].encode()])]
    with mock.patch('acme.challenge.service.dns.asyncresolver.Resolver.resolve', new_callable=mock.AsyncMock, return_value=answer):
        asyncio.run(service.check_dns_challenge_is_fulfilled(domain='example.org', token='token', jwk=account_jwk))


@pytest.mark.parametrize('recursive_result', ['wrong', 'missing'])
def test_dns_rejects_missing_or_wrong_txt_record(testclient, account_jwk, recursive_result, monkeypatch):
    from acme.challenge import service
    from acme.exceptions import ACMEException
    from config import settings

    monkeypatch.setattr(settings.acme, 'dns01_resolvers', None)
    answer = mock.Mock()
    answer.__iter__ = mock.Mock(return_value=iter([mock.Mock(strings=[b'wrong-value'])]))
    result = answer if recursive_result == 'wrong' else dns.resolver.NoAnswer()
    with (
        mock.patch('acme.challenge.service.dns.asyncresolver.Resolver.resolve', new_callable=mock.AsyncMock) as recursive,
        mock.patch('acme.challenge.service.asyncio.sleep', new_callable=mock.AsyncMock),
    ):
        if isinstance(result, Exception):
            recursive.side_effect = result
        else:
            recursive.return_value = result
        with pytest.raises(ACMEException) as error:
            asyncio.run(service.check_dns_challenge_is_fulfilled(domain='example.org', token='token', jwk=account_jwk))
    assert error.value.exc_type == 'dns'


@pytest.mark.parametrize('other_result', [None, {'wrong'}, set()])
def test_trusted_resolvers_handle_outages_and_conflicts(testclient, account_jwk, monkeypatch, other_result):
    from acme.challenge import service
    from config import settings

    monkeypatch.setattr(settings.acme, 'dns01_resolvers', '192.0.2.1,192.0.2.2')
    expected = service.dns_challenge_value('token', account_jwk)
    with (
        mock.patch('acme.challenge.service.trusted_txt_values', new_callable=mock.AsyncMock, side_effect=[{expected}, other_result] * 3) as lookup,
        mock.patch('acme.challenge.service.asyncio.sleep', new_callable=mock.AsyncMock),
    ):
        if other_result is None:
            asyncio.run(service.check_dns_challenge_is_fulfilled(domain='example.org', token='token', jwk=account_jwk))
            assert lookup.await_count == 2
        else:
            with pytest.raises(service.ACMEException):
                asyncio.run(service.check_dns_challenge_is_fulfilled(domain='example.org', token='token', jwk=account_jwk))
            assert lookup.await_count == 6


@pytest.mark.parametrize('error', [dns.resolver.NXDOMAIN(), dns.resolver.NoAnswer(), dns.resolver.NoNameservers(), dns.exception.Timeout()])
def test_trusted_resolver_classifies_dns_results(testclient, monkeypatch, error):
    from acme.challenge import service

    with mock.patch('acme.challenge.service.dns.asyncresolver.Resolver') as resolver_class:
        resolver = resolver_class.return_value
        resolver.resolve = mock.AsyncMock(side_effect=error)
        result = asyncio.run(service.trusted_txt_values(dns.name.from_text('_acme-challenge.example.org.'), '192.0.2.1'))
    if isinstance(error, dns.exception.Timeout):
        assert result is None
    else:
        assert result == set()
    assert resolver.nameservers == ['192.0.2.1']
    assert resolver.resolve.await_args.kwargs['tcp'] is True


def test_trusted_resolvers_all_unavailable_fail(testclient, account_jwk, monkeypatch):
    from acme.challenge import service
    from config import settings

    monkeypatch.setattr(settings.acme, 'dns01_resolvers', '192.0.2.1,192.0.2.2')
    with (
        mock.patch('acme.challenge.service.trusted_txt_values', new_callable=mock.AsyncMock, return_value=None) as lookup,
        mock.patch('acme.challenge.service.asyncio.sleep', new_callable=mock.AsyncMock),
        mock.patch('acme.challenge.service.dns.asyncresolver.Resolver') as system_resolver,
        pytest.raises(service.ACMEException),
    ):
        asyncio.run(service.check_dns_challenge_is_fulfilled(domain='example.org', token='token', jwk=account_jwk))
    assert lookup.await_count == 6
    system_resolver.assert_not_called()


@pytest.mark.parametrize('value,valid', [(None, True), ('', True), ('192.0.2.1, 2001:db8::1', True), ('dns.example.org', False), ('192.0.2.1,', False)])
def test_dns_resolver_configuration(value, valid, monkeypatch):
    monkeypatch.setenv('CA_ENCRYPTION_KEY', 'M8L6RSYPiHHr6GogXmkQIs7gVia_K5fDDJiNK7zUt0k=')
    monkeypatch.setenv('EXTERNAL_URL', 'http://localhost:8000/')
    monkeypatch.setenv('DB_DSN', 'postgresql://postgres:postgres@localhost/postgres')
    monkeypatch.delenv('MAIL', raising=False)
    from config import AcmeSettings

    if valid:
        assert AcmeSettings(dns01_resolvers=value).dns01_resolvers == ('192.0.2.1,2001:db8::1' if value else None)
    else:
        with pytest.raises(pydantic.ValidationError):
            AcmeSettings(dns01_resolvers=value)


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
