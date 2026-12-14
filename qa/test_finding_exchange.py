"""Fast checks for the private finding transfer adapter."""
from dataclasses import replace
import unittest
from unittest.mock import Mock, patch

from finding_exchange import Consent, Correction, Destination, Exchange, ORIGINAL_NAME


class TransferBoundary(unittest.TestCase):
    def setUp(self):
        self.destination = Destination('https://finding-a.invalid', 'findings/formatting')
        self.transfer = Exchange(self.destination, 'http://127.0.0.1:12345', 'publisher', '1' * 64)
        self.consent = Consent(b'PRIVATE TRIAL', b'PRIVATE POLICY', b'aggregate bytes', b'PRIVATE REVIEW', 140)

    def test_consent_precedes_network_and_signer(self):
        with patch('finding_exchange.verify_export', side_effect=ValueError('expired')) as verify, \
                patch('finding_exchange.signed_post') as deliver, patch('finding_exchange.subprocess.run') as signer:
            with self.assertRaisesRegex(ValueError, 'expired'):
                self.transfer.publish('fixture-signer', '2' * 64, self.consent, now=140)
            verify.assert_called_once()
            signer.assert_not_called()
            deliver.assert_not_called()

    def test_only_exact_loopback_transport_is_accepted(self):
        for value in ('https://finding-a.invalid', 'http://127.0.0.1:2/', 'http://127.0.0.1:01',
                      'http://127.0.0.1:65536', 'http://user@127.0.0.1:1', 'http://localhost:1'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                replace(self.transfer, endpoint=value)

    def test_valid_reviewer_evidence_does_not_cross_transport(self):
        def sign(args, *, env, input, **_):
            self.assertEqual(args[-1], 'sign-registry-manifest')
            self.assertEqual(set(env), {'TIXOLOGY_SECRET_KEY'})
            self.assertNotIn(b'PRIVATE', input)
            return Mock(stdout=b'{"fixture":"signed"}\n')

        with patch('finding_exchange.verify_export') as verify, \
                patch('finding_exchange.subprocess.run', side_effect=sign), \
                patch('finding_exchange.signed_post', return_value={'name': 'wrong'}) as deliver:
            with self.assertRaisesRegex(ValueError, 'receipt'):
                self.transfer.publish('fixture-signer', '2' * 64, self.consent, now=120)
            reviewed = verify.call_args.kwargs['publisher_scope']
            self.assertEqual((reviewed.publisher, reviewed.grant_id), (self.transfer.publisher, self.transfer.grant_id))
            payload = deliver.call_args.args[-1]
            self.assertEqual(set(payload), {'grant_id', 'envelope', 'payloads'})
            self.assertEqual(ORIGINAL_NAME, 'formatting-finding')

    def test_correction_requires_an_independently_pinned_original_source(self):
        correction = Correction(self.destination.origin, self.transfer.publisher, self.destination.namespace,
                                ORIGINAL_NAME, '1', '3' * 64)
        with patch('finding_exchange.verify_export'), patch('finding_exchange.signed_post') as deliver, \
                patch('finding_exchange.subprocess.run') as signer:
            with self.assertRaisesRegex(ValueError, 'original source'):
                self.transfer.publish('fixture-signer', '2' * 64, replace(self.consent, correction=correction), now=120)
            signer.assert_not_called()
            deliver.assert_not_called()


if __name__ == '__main__':
    unittest.main()
