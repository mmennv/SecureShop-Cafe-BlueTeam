"""Optional SP-initiated SAML 2.0 profile with a pinned IdP signing certificate."""
import base64
import binascii
import importlib.util
import re
import secrets
import xml.etree.ElementTree as XML  # nosec B405 - generates SP-owned XML only
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from cryptography import x509

SAML = 'urn:oasis:names:tc:SAML:2.0:assertion'
PROTOCOL = 'urn:oasis:names:tc:SAML:2.0:protocol'
METADATA = 'urn:oasis:names:tc:SAML:2.0:metadata'
DS = 'http://www.w3.org/2000/09/xmldsig#'
POST_BINDING = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST'
NAME_FORMAT = 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent'
SUCCESS = 'urn:oasis:names:tc:SAML:2.0:status:Success'
BEARER = 'urn:oasis:names:tc:SAML:2.0:cm:bearer'
FLOW_AGE = 300
MAX_ASSERTION_AGE = 600
MAX_FORM = 131_072
FLOW_TOKEN = re.compile(r'[A-Za-z0-9_-]{43}')
SAML_ID = re.compile(r'[A-Za-z_][A-Za-z0-9_.-]{0,199}')


class SamlRejected(ValueError):
    """An untrusted response that is safe to reject without logging its contents."""


def tag(namespace, name):
    return '{' + namespace + '}' + name


def valid_subject(value):
    return bool(value and 0 < len(value) <= 512 and value.isprintable() and value == value.strip())


@dataclass(frozen=True)
class Settings:
    origin: str
    entity_id: str
    issuer: str
    sso_url: str
    certificate: bytes

    @property
    def acs(self):
        return self.origin + '/saml/acs'

    @property
    def secure(self):
        return self.origin.startswith('https://')

    @property
    def flow_cookie_name(self):
        return '__Host-secureshop-saml' if self.secure else 'secureshop-saml'

    def flow_cookie(self, token, age=FLOW_AGE):
        flags = '; Secure; SameSite=None' if self.secure else '; SameSite=Lax'
        return f'{self.flow_cookie_name}={token}; Path=/; HttpOnly; Max-Age={age}{flags}'

    @classmethod
    def from_environment(cls, env):
        if env.get('SECURESHOP_SAML_ENABLED') != '1':
            return None
        if importlib.util.find_spec('signxml') is None:
            raise ValueError('Install requirements-saml.txt to enable SAML.')
        origin = env.get('SECURESHOP_SAML_ORIGIN', '').rstrip('/')
        sso = env.get('SECURESHOP_SAML_IDP_SSO', '')
        public = urlsplit(origin)
        idp = urlsplit(sso)
        for url, parts in ((origin, public), (sso, idp)):
            if (parts.scheme not in {'https', 'http'} or not parts.hostname or
                    parts.username is not None or parts.password is not None or parts.fragment or
                    any(character.isspace() for character in url) or '\\' in url):
                raise ValueError('Invalid SAML endpoint.')
            if parts.scheme == 'http' and parts.hostname != 'localhost':
                raise ValueError('SAML HTTP development endpoints must use localhost.')
            if parts.port == 0:
                raise ValueError('Invalid SAML endpoint port.')
        if public.path or public.query:
            raise ValueError('SAML origin must contain only the scheme, host and optional port.')
        if public.scheme == 'https' and env.get('SECURESHOP_HTTPS') != '1':
            raise ValueError('Enable HTTPS session cookies for the HTTPS SAML origin.')
        if public.scheme == 'http' and (idp.scheme != 'http' or env.get('SECURESHOP_HTTPS') == '1'):
            raise ValueError('SAML HTTP mode requires a same-site localhost HTTP IdP.')
        if public.scheme == 'https' and idp.scheme != 'https':
            raise ValueError('SAML HTTPS mode requires an HTTPS IdP.')
        entity_id = env.get('SECURESHOP_SAML_SP_ENTITY', origin + '/saml/metadata')
        issuer = env.get('SECURESHOP_SAML_IDP_ENTITY')
        if not valid_subject(entity_id) or not valid_subject(issuer):
            raise ValueError('Configure both SAML entity IDs.')
        certificate = Path(env.get('SECURESHOP_SAML_IDP_CERT', '')).read_bytes()
        if len(certificate) > 16_384 or certificate.count(b'-----BEGIN CERTIFICATE-----') != 1:
            raise ValueError('Configure a single IdP certificate in PEM format.')
        x509.load_pem_x509_certificate(certificate)
        return cls(origin, entity_id, issuer, sso, certificate)


def metadata(settings):
    root = XML.Element(tag(METADATA, 'EntityDescriptor'), entityID=settings.entity_id)
    descriptor = XML.SubElement(root, tag(METADATA, 'SPSSODescriptor'),
                                protocolSupportEnumeration=PROTOCOL, AuthnRequestsSigned='false',
                                WantAssertionsSigned='true')
    XML.SubElement(descriptor, tag(METADATA, 'NameIDFormat')).text = NAME_FORMAT
    XML.SubElement(descriptor, tag(METADATA, 'AssertionConsumerService'), Binding=POST_BINDING,
                   Location=settings.acs, index='0', isDefault='true')
    return XML.tostring(root, encoding='utf-8', xml_declaration=True)


def request_redirect(settings, now):
    request_id = '_' + secrets.token_hex(24)
    relay = secrets.token_urlsafe(32)
    root = XML.Element(tag(PROTOCOL, 'AuthnRequest'), ID=request_id, Version='2.0',
                       IssueInstant=datetime.fromtimestamp(now, timezone.utc).isoformat().replace('+00:00', 'Z'),
                       Destination=settings.sso_url, AssertionConsumerServiceURL=settings.acs,
                       ProtocolBinding=POST_BINDING)
    XML.SubElement(root, tag(SAML, 'Issuer')).text = settings.entity_id
    XML.SubElement(root, tag(PROTOCOL, 'NameIDPolicy'), Format=NAME_FORMAT, AllowCreate='true')
    packed = base64.b64encode(zlib.compress(XML.tostring(root), wbits=-15)).decode('ascii')
    separator = '&' if urlsplit(settings.sso_url).query else '?'
    url = settings.sso_url + separator + urlencode({'SAMLRequest': packed, 'RelayState': relay})
    return request_id, relay, url


def required(node, namespace, name):
    children = node.findall(tag(namespace, name))
    if len(children) != 1:
        raise SamlRejected('Expected a unique SAML element.')
    return children[0]


def value(node):
    if len(node) or not valid_subject(node.text):
        raise SamlRejected('Expected a plain SAML value.')
    return node.text


def timestamp(raw):
    if not raw or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z', raw):
        raise SamlRejected('Expected a UTC timestamp.')
    return datetime.fromisoformat(raw).timestamp()


@dataclass(frozen=True)
class Identity:
    subject: str
    assertion_id: str
    expires_at: int
    valid_until: float


def verify(settings, encoded, request_id, now):
    """Verify the direct signed assertion and consume identity fields from that node only."""
    from lxml import etree
    from signxml import SignatureConfiguration, XMLVerifier
    from signxml.exceptions import SignXMLException
    from signxml.algorithms import DigestAlgorithm, SignatureMethod

    try:
        parser = etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)
        envelope = etree.fromstring(base64.b64decode(encoded, validate=True), parser)
        if (envelope.getroottree().docinfo.doctype or envelope.tag != tag(PROTOCOL, 'Response') or
                any(not isinstance(item.tag, str) for item in envelope.iter()) or
                len(list(envelope.iter(tag(SAML, 'Assertion')))) != 1 or
                envelope.get('Version') != '2.0' or not SAML_ID.fullmatch(envelope.get('ID', '')) or
                envelope.get('Destination') != settings.acs or envelope.get('InResponseTo') != request_id):
            raise SamlRejected('Response header is invalid.')
        if value(required(envelope, SAML, 'Issuer')) != settings.issuer:
            raise SamlRejected('Unexpected response issuer.')
        status = required(envelope, PROTOCOL, 'Status')
        if required(status, PROTOCOL, 'StatusCode').get('Value') != SUCCESS:
            raise SamlRejected('Response status was unsuccessful.')

        candidate = required(envelope, SAML, 'Assertion')
        assertion_id = candidate.get('ID', '')
        if not SAML_ID.fullmatch(assertion_id) or assertion_id == envelope.get('ID'):
            raise SamlRejected('Invalid assertion ID.')
        signature = required(candidate, DS, 'Signature')
        signed_info = required(signature, DS, 'SignedInfo')
        if required(signed_info, DS, 'Reference').get('URI') != '#' + assertion_id:
            raise SamlRejected('The signature must reference the assertion itself.')
        cert = x509.load_pem_x509_certificate(settings.certificate)
        at = datetime.fromtimestamp(now, timezone.utc)
        if not cert.not_valid_before_utc <= at <= cert.not_valid_after_utc:
            raise SamlRejected('IdP certificate is outside its validity period.')
        config = SignatureConfiguration(
            location='./', expect_references=1,
            signature_methods=frozenset({SignatureMethod.RSA_SHA256, SignatureMethod.RSA_SHA384,
                                         SignatureMethod.RSA_SHA512, SignatureMethod.ECDSA_SHA256}),
            digest_algorithms=frozenset({DigestAlgorithm.SHA256, DigestAlgorithm.SHA384, DigestAlgorithm.SHA512}),
        )
        signed = XMLVerifier().verify(candidate, x509_cert=cert, expect_config=config, id_attribute='ID').signed_xml
        if (signed is None or signed.tag != tag(SAML, 'Assertion') or signed.get('ID') != assertion_id or
                signed.get('Version') != '2.0' or value(required(signed, SAML, 'Issuer')) != settings.issuer):
            raise SamlRejected('Unexpected signed assertion.')
        return signed_identity(settings, signed, assertion_id, request_id, now)
    except (SignXMLException, etree.LxmlError, binascii.Error, ValueError, TypeError) as exc:
        raise SamlRejected('SAML response rejected.') from exc


def signed_identity(settings, signed, assertion_id, request_id, now):
    issued = timestamp(signed.get('IssueInstant'))
    conditions = required(signed, SAML, 'Conditions')
    expiry = timestamp(conditions.get('NotOnOrAfter'))
    if (not now - MAX_ASSERTION_AGE <= issued <= now + 30 or
            not timestamp(conditions.get('NotBefore')) <= now < expiry or expiry > issued + MAX_ASSERTION_AGE):
        raise SamlRejected('Assertion is outside its permitted time window.')
    audience = required(conditions, SAML, 'AudienceRestriction')
    if len(conditions) != 1 or value(required(audience, SAML, 'Audience')) != settings.entity_id or len(audience) != 1:
        raise SamlRejected('Unexpected audience or condition.')

    subject = required(signed, SAML, 'Subject')
    confirmation = required(subject, SAML, 'SubjectConfirmation')
    data = required(confirmation, SAML, 'SubjectConfirmationData')
    bearer_expiry = timestamp(data.get('NotOnOrAfter'))
    if (confirmation.get('Method') != BEARER or data.get('Recipient') != settings.acs or
            data.get('InResponseTo') != request_id or not now < bearer_expiry <= issued + MAX_ASSERTION_AGE or
            data.get('NotBefore') is not None or data.get('Address') is not None):
        raise SamlRejected('Bearer confirmation is invalid.')
    authn = required(signed, SAML, 'AuthnStatement')
    if timestamp(authn.get('AuthnInstant')) > now + 30:
        raise SamlRejected('Authentication time is in the future.')
    context = required(authn, SAML, 'AuthnContext')
    descriptions = ('AuthnContextClassRef', 'AuthnContextDecl', 'AuthnContextDeclRef')
    if not any(context.find(tag(SAML, name)) is not None for name in descriptions):
        raise SamlRejected('Missing authentication context declaration.')
    session_expiry = authn.get('SessionNotOnOrAfter')
    session_end = timestamp(session_expiry) if session_expiry is not None else expiry
    if session_end <= now:
        raise SamlRejected('IdP authentication expired.')
    name = required(subject, SAML, 'NameID')
    if (name.get('Format') != NAME_FORMAT or name.get('NameQualifier', settings.issuer) != settings.issuer or
            name.get('SPNameQualifier', settings.entity_id) != settings.entity_id or name.get('SPProvidedID') is not None):
        raise SamlRejected('A persistent, correctly scoped NameID is required.')
    # Keep the assertion ID reserved through the full lifetime of a fresh
    # assertion with this IssueInstant, including any fractional second.
    end = min(expiry, bearer_expiry, session_end)
    return Identity(value(name), assertion_id, int(issued) + MAX_ASSERTION_AGE + 1, end)
