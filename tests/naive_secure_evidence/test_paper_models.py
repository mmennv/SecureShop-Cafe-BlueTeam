"""Measure incomplete controls on inert records.

These models evaluate labels, counts, and harmless text. Production checks
run separately in the same suite. No model builds a usable request,
credential, query, or state-changing service.
"""

from dataclasses import dataclass, replace
from html.parser import HTMLParser
import json
import unittest
from urllib.parse import parse_qsl
from xml.etree import ElementTree

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class MarkupObserver(HTMLParser):
    def __init__(self):
        super().__init__()
        self.elements = []

    def handle_starttag(self, tag, attrs):
        self.elements.append(tag)


@dataclass(frozen=True)
class SessionCard:
    label: str
    context: str


class PaperControlModels(unittest.TestCase):
    def observe(self, topic, actual, expected, scope):
        self.assertEqual(actual, expected)
        print('PAPER_CONTROL ' + json.dumps({
            'topic': topic,
            'case': self.id(),
            'observed_baseline': actual,
            'model_scope': scope,
        }, sort_keys=True))

    def test_markup_becomes_an_element_when_treated_as_markup(self):
        observer = MarkupObserver()
        observer.feed('<em>Paper sample</em>')
        self.observe(2, {'elements_created': observer.elements}, {'elements_created': ['em']},
                     'Harmless formatting parsed as an element. Models the text/markup boundary only; '
                     'no script or browser execution.')

    def test_session_presence_does_not_prove_form_intent(self):
        submission = {'session_present': True, 'intent_proof_present': False}
        eligible = submission['session_present']
        self.observe(3, {'eligible': eligible, 'proof_present': submission['intent_proof_present']},
                     {'eligible': True, 'proof_present': False},
                     'Cookie-presence-only eligibility for a fictional form. No cross-site request or write.')

    def test_identifier_lookup_omits_the_owner(self):
        cards = [{'receipt': 'practice-a', 'owner': 'second'}]
        requested = 'practice-a'
        match_count = sum(card['receipt'] == requested for card in cards)
        self.observe(4, {'foreign_cards_matched': match_count}, {'foreign_cards_matched': 1},
                     'An identifier-only match in an inert index for viewer first. No receipt contents or access.')

    def test_authenticated_status_does_not_prove_staff_membership(self):
        staff_route = {'authenticated': True, 'staff': False}
        eligible = staff_route['authenticated']
        self.observe(5, {'staff_candidate': eligible, 'staff': staff_route['staff']},
                     {'staff_candidate': True, 'staff': False},
                     'An authentication-only gate on paper metadata includes a non-staff candidate.')

    def test_generic_field_list_includes_restricted_properties(self):
        submitted_fields = {'display_name', 'role', 'credit'}
        profile_fields = {'display_name'}
        overbroad_candidates = sorted(submitted_fields - profile_fields)
        self.observe(6, {'extra_write_candidates': overbroad_candidates},
                     {'extra_write_candidates': ['credit', 'role']},
                     'A field-selection model includes restricted candidates. No object is mutated and no role is granted.')

    def test_collapsing_repeated_fields_discards_ambiguity(self):
        pairs = parse_qsl('label=first&label=second', strict_parsing=True)
        self.observe(36, {'incoming_fields': len(pairs), 'collapsed_fields': len(dict(pairs))},
                     {'incoming_fields': 2, 'collapsed_fields': 1},
                     'Two harmless values collapse to one under generic parsing. No real request in the model.')

    def test_counting_work_without_a_budget_admits_an_extra_item(self):
        remaining_slots = 0
        proposed_work = ['practice-work-item']
        self.observe(9, {'remaining_slots': remaining_slots, 'queued_past_limit': len(proposed_work)},
                     {'remaining_slots': 0, 'queued_past_limit': 1},
                     'A paper work queue with no budget check. No credentials, guessing, or login requests in the model.')

    def test_distinct_public_labels_reveal_a_record_category(self):
        public_labels = {'present': 'Already listed', 'absent': 'Added to the list'}
        self.observe(37, {'distinct_public_outcomes': len(set(public_labels.values()))},
                     {'distinct_public_outcomes': 2},
                     'Fictional output labels distinguish record presence. No account lookups or discovery in the model.')

    def test_relabeling_context_without_rotation_keeps_old_identity(self):
        before = SessionCard('paper-label', 'anonymous')
        after = replace(before, context='signed-in')
        self.observe(10, {'label_reused': before.label == after.label, 'context_changed': before.context != after.context},
                     {'label_reused': True, 'context_changed': True},
                     'An inert record reuses its label across a context change. No session token is set or reused.')

    def test_presence_only_index_retains_expired_record(self):
        entries = {'practice-card': 10}
        elapsed_time = 12
        self.observe(38, {'record_present': 'practice-card' in entries,
                          'past_deadline': elapsed_time > entries['practice-card']},
                     {'record_present': True, 'past_deadline': True},
                     'A paper lookup still returns a record after its deadline. No expired credential is issued.')

    def test_rolling_count_alone_has_no_persistent_lock_state(self):
        now = 21
        history = [10, 11, 12]
        lock_until = 24
        self.observe(12, {'recent_events': sum(time > now - 5 for time in history), 'active_lock': now < lock_until},
                     {'recent_events': 0, 'active_lock': True},
                     'A fictional history window empties while its independent lock remains active. '
                     'No authentication requests or lock evasion.')

    def test_current_step_may_already_be_consumed(self):
        current_step = 35
        claimed_steps = {35}
        self.observe(11, {'eligible_by_time': current_step in range(34, 37),
                          'already_claimed': current_step in claimed_steps},
                     {'eligible_by_time': True, 'already_claimed': True},
                     'A timing-only paper rule admits a consumed slot. No TOTP secret, factor code or login request.')

    def test_issued_record_is_not_proof_of_an_unused_current_record(self):
        all_issued = {'retired-label', 'used-current-label', 'unused-current-label'}
        current_unused = {'unused-current-label'}
        self.observe(13, {'eligible_by_issuance': len(all_issued), 'eligible_by_current_unused_set': len(current_unused)},
                     {'eligible_by_issuance': 3, 'eligible_by_current_unused_set': 1},
                     'Paper issuance records include consumed and retired entries. No recovery token is generated.')

    def test_two_paper_snapshots_can_both_describe_one_pending_item(self):
        pending_views = [{'item': 'practice', 'claimed': False}, {'item': 'practice', 'claimed': False}]
        self.observe(14, {'pending_observations': sum(not row['claimed'] for row in pending_views),
                          'distinct_items': len({row['item'] for row in pending_views})},
                     {'pending_observations': 2, 'distinct_items': 1},
                     'Two inert views of the same item illustrate why observation is separate from an atomic claim. '
                     'No WebAuthn challenge or signed response is created.')

    def test_present_origin_and_party_names_can_still_mismatch(self):
        configured = ('practice-origin', 'practice-party')
        presented = ('other-origin', 'other-party')
        self.observe(39, {'fields_present': sum(bool(item) for item in presented),
                          'exact_matches': sum(a == b for a, b in zip(configured, presented, strict=True))},
                     {'fields_present': 2, 'exact_matches': 0},
                     'Opaque labels distinguish presence from exact identity. No WebAuthn data is produced.')

    def test_present_issuer_name_is_not_a_configured_issuer(self):
        trusted = {'practice-provider'}
        paper_issuer = 'different-provider'
        self.observe(23, {'present': bool(paper_issuer), 'in_trust_set': paper_issuer in trusted},
                     {'present': True, 'in_trust_set': False},
                     'Issuer allowlist membership on paper labels. No assertion, signature or trust material is created.')

    def test_attached_signature_bytes_do_not_validate_changed_content(self):
        key = Ed25519PrivateKey.generate()
        document = b'Practice menu: tea'
        signature = key.sign(document)
        verifier = key.public_key()
        verifier.verify(signature, document)
        with self.assertRaises(InvalidSignature) as rejected:
            verifier.verify(signature, b'Practice menu: coffee')
        self.observe(22, {'signature_field_present': bool(signature), 'changed_document_error': type(rejected.exception).__name__},
                     {'signature_field_present': True, 'changed_document_error': 'InvalidSignature'},
                     'A detached Ed25519 check uses harmless text and an ephemeral key. The model proves content '
                     'binding and does not construct XML signatures, assertions or credentials.')

    def test_three_present_routing_labels_can_name_the_wrong_target(self):
        expected = {'audience': 'cafe', 'recipient': 'receiver', 'destination': 'door'}
        presented = {'audience': 'library', 'recipient': 'desk', 'destination': 'hall'}
        self.observe(40, {'fields_present': sum(bool(value) for value in presented.values()),
                          'matching_labels': sum(expected[key] == value for key, value in presented.items())},
                     {'fields_present': 3, 'matching_labels': 0},
                     'Routing-label presence is distinct from the configured target. No federated message is constructed.')

    def test_well_formed_time_window_can_already_have_ended(self):
        starts, ends, observed = 10, 15, 20
        self.observe(24, {'ordered_window': starts < ends, 'active_at_observation': starts <= observed < ends},
                     {'ordered_window': True, 'active_at_observation': False},
                     'Abstract validity bounds illustrate expiry independent of time syntax. No assertion is constructed.')

    def test_nonempty_reference_can_be_for_a_different_request(self):
        pending = 'paper-request-one'
        reference = 'paper-request-two'
        self.observe(25, {'reference_present': bool(reference), 'bound_to_pending': pending == reference},
                     {'reference_present': True, 'bound_to_pending': False},
                     'Opaque transaction labels demonstrate exact correlation. No callback or assertion is produced.')

    def test_provider_labels_do_not_establish_local_privilege(self):
        enrollment = {'local_role': 'customer', 'external_label': 'elevated'}
        self.observe(27, {'external_claim_present': bool(enrollment['external_label']),
                          'local_admin': enrollment['local_role'] == 'admin'},
                     {'external_claim_present': True, 'local_admin': False},
                     'A paper identity record shows a provider label with no local elevation. No account is linked.')

    def test_a_correlated_delivery_may_name_a_completed_flow(self):
        registered_flows = {'paper-flow'}
        completed_flows = {'paper-flow'}
        delivery_reference = 'paper-flow'
        self.observe(26, {'eligible_by_correlation': delivery_reference in registered_flows,
                          'flow_already_completed': delivery_reference in completed_flows},
                     {'eligible_by_correlation': True, 'flow_already_completed': True},
                     'A paper delivery record remains correlated after completion. No callback, XML or session creation.')

    def test_first_match_silently_selects_from_ambiguous_harmless_xml(self):
        cards = ElementTree.fromstring('<cards><label>tea</label><label>coffee</label></cards>')
        self.observe(41, {'first_label': cards.findtext('label'), 'matching_labels': len(cards.findall('label'))},
                     {'first_label': 'tea', 'matching_labels': 2},
                     'A harmless XML label selector silently chooses one of two matches. This models cardinality only. '
                     'No SAML document, entity resolution, or signature wrapping runs.')

    def test_derived_totals_depend_on_the_price_source(self):
        quantity, paper_quote, catalog_cents = 1, 100, 2499
        self.observe(28, {'quoted_total': quantity * paper_quote, 'catalog_total': quantity * catalog_cents},
                     {'quoted_total': 100, 'catalog_total': 2499},
                     'A fictional invoice calculated from a quote understates the catalog total. No checkout request.')

    def test_coupon_existence_alone_does_not_account_for_prior_use(self):
        valid_coupon_ids = {'paper-discount'}
        used_ids = {'paper-discount'}
        selected = 'paper-discount'
        self.observe(30, {'found_by_catalog_only': selected in valid_coupon_ids, 'already_used': selected in used_ids},
                     {'found_by_catalog_only': True, 'already_used': True},
                     'A paper offer remains in the catalog after use. No new redemption takes place.')

    def test_unscoped_history_counts_another_owners_order(self):
        cards = [{'owner': 'one'}, {'owner': 'two'}, {'owner': 'one'}]
        viewer = 'two'
        self.observe(35, {'global_total': len(cards), 'viewer_total': sum(card['owner'] == viewer for card in cards)},
                     {'global_total': 3, 'viewer_total': 1},
                     'An aggregate history list has a broader count than the viewer-owned list; no records are disclosed.')

    def test_counting_repeat_receipts_as_sales_overstates_one_operation(self):
        returned_receipts = ['paper-sale-a', 'paper-sale-a']
        self.observe(32, {'responses': len(returned_receipts), 'distinct_sales': len(set(returned_receipts))},
                     {'responses': 2, 'distinct_sales': 1},
                     'Paper receipt counting distinguishes response count from committed sale identity. '
                     'No checkout replay is generated.')

    def test_distinct_request_labels_can_refer_to_one_cart(self):
        paper_requests = [('request-one', 'cart-a'), ('request-two', 'cart-a')]
        request_ids, carts = zip(*paper_requests, strict=True)
        self.observe(42, {'request_scope_count': len(set(request_ids)), 'cart_scope_count': len(set(carts))},
                     {'request_scope_count': 2, 'cart_scope_count': 1},
                     'A ledger keyed by request labels counts two candidates for one fictional cart. No charging or retry.')

    def test_independent_stock_snapshots_overstate_available_units(self):
        stock_snapshot = 1
        paper_demand = [1, 1]
        independently_fits = sum(demand <= stock_snapshot for demand in paper_demand)
        self.observe(43, {'independently_eligible': independently_fits, 'available_units': stock_snapshot},
                     {'independently_eligible': 2, 'available_units': 1},
                     'A static capacity calculation overstates one available unit. The model runs no concurrency or writes.')
