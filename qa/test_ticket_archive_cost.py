"""Guard measurements against silent loss of probe coverage."""
import unittest

from ticket_archive_cost import verify


class ArchiveCosts(unittest.TestCase):
    def test_require_real_measurements(self):
        profile = dict(first=1, repeat=0, access=1, batch=40, projection=36,
                       original=34084, hot=1200, node_delta=-32000, search_delta=-32000, blobs=[8562] * 4, sidecars=4)
        verify(profile)
        for key, invalid in dict(first=0, repeat=1, access=0, batch=0,
                                 projection=0, hot=34084, blobs=[8562] * 3,
                                 node_delta=0, search_delta=0, sidecars=3).items():
            with self.subTest(key=key), self.assertRaises(AssertionError):
                verify({**profile, key: invalid})


if __name__ == "__main__":
    unittest.main()
