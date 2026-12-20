import unittest
from unittest.mock import patch
from monitor import Channel, parse


def row(n):
    return dict(record=n, id=str(n), timestamp="2026-01-01T00:00:00Z")


class ChannelTests(unittest.TestCase):
    @patch("monitor.query")
    def test_burst(self, read):
        end = 100
        def query(label, count, after=None):
            start = max(1,end-count+1) if after is None else after+1
            return [row(n) for n in range(start,min(start+count,end+1))]
        read.side_effect = query
        c = Channel("System")
        self.assertEqual(c.collect()['added'],100)
        end = 1500
        self.assertEqual(c.collect()['pending'],900)
        self.assertEqual(c.collect()['pending'],400)
        self.assertEqual(c.collect()['evicted'],300)
        self.assertEqual(c.collect()['added'],0)
        self.assertEqual([r['record'] for r in c.rows],list(range(301,1501)))

    @patch("monitor.query")
    def test_gap_reset_recovery(self, read):
        c = Channel("Defender")
        read.side_effect = [[row(1)], PermissionError(), [row(8)], [row(7),row(8)], [row(2)], [row(1),row(2)]]
        c.collect()
        status = c.collect()
        self.assertEqual(status['state'],'Access denied')
        self.assertEqual(status['retained'],1)
        status = c.collect()
        self.assertEqual(status['skippedIds'],5)
        self.assertEqual(status['state'],'Ready')
        self.assertEqual(c.collect()['resets'],1)
        self.assertEqual(len(c.rows),2)

    def test_mapping_and_minimization(self):
        for name, code, expected in [('Security',1102,'audit_clear'),('Defender',5001,'protection_off'),
                                     ('Defender',1118,'remediation_error'),('Sysmon',25,'tampering'),
                                     ('Sysmon',16,'sysmon_config'),('System',25,'observation')]:
            xml = f"""<Events><Event><System><EventID>{code}</EventID>
            <EventRecordID>7</EventRecordID><Provider Name="test"/>
            <Computer>lab</Computer><TimeCreated SystemTime="2026-01-01T00:00:00Z"/>
            </System><EventData><Data Name="CommandLine">PRIVATE_CONTENT</Data></EventData></Event></Events>"""
            result = next(parse(name, xml))
            self.assertEqual(result['type'],expected)
            self.assertNotIn('PRIVATE_CONTENT',str(result))


if __name__ == '__main__':
    unittest.main()
