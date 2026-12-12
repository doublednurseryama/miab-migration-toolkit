"""External inbound SMTP test against a fake SMTP server (synthetic)."""
import unittest

import inbound_smtp as ib
import miabmig

LOCAL = {"a@one.invalid", "b@one.invalid"}


class FakeSMTP:
    log = []
    open_relay = False
    tls = True

    def __init__(self, host, port, local_hostname=None, timeout=None):
        self.rcpt_to = None

    def ehlo(self):
        return 250, b"ok"

    def has_extn(self, name):
        return self.tls and name == "starttls"

    def starttls(self, context=None):
        FakeSMTP.log.append("starttls")

    def mail(self, sender):
        return 250, b"ok"

    def rcpt(self, rcpt):
        if rcpt in LOCAL or (FakeSMTP.open_relay and not rcpt.endswith("@one.invalid")):
            self.rcpt_to = rcpt
            return 250, b"ok"
        if rcpt.endswith("@one.invalid"):
            return 550, b"5.1.1 unknown"
        return 554, b"5.7.1 relay access denied"

    def data(self, text):
        FakeSMTP.log.append(("data", self.rcpt_to))
        return (451, b"greylisted") if self.rcpt_to == "b@one.invalid" and FakeSMTP.greylist else (250, b"queued")

    def rset(self):
        return 250, b"ok"

    def quit(self):
        pass

    def close(self):
        pass


class InboundSmtpTests(unittest.TestCase):
    def setUp(self):
        FakeSMTP.log, FakeSMTP.open_relay, FakeSMTP.tls, FakeSMTP.greylist = [], False, True, False
        self.s = ib.Session("mail.lab.test", 25, "probe.invalid", "required", None, 5, smtp_class=FakeSMTP)

    def test_expected_behaviour(self):
        summary, details = ib.run(self.s, "p@x.invalid", ["a@one.invalid", "b@one.invalid"], ["nobody@one.invalid"],
                                  ["x@elsewhere.invalid"])
        self.assertEqual(summary["verdict"], "inbound_as_expected")
        self.assertEqual((summary["recipients_accepted"], summary["unknown_rejected"], summary["relay_refused"]),
                         (2, 1, 1))
        self.assertEqual(summary["tls"], "unverified")
        self.assertEqual(len({d["message_id"] for d in details if "message_id" in d}), 2)
        self.assertNotIn(("data", "x@elsewhere.invalid"), FakeSMTP.log)

    def test_open_relay_never_gets_data(self):
        FakeSMTP.open_relay = True
        summary, _ = ib.run(self.s, "p@x.invalid", [], [], ["x@elsewhere.invalid"])
        self.assertEqual((summary["open_relay"], summary["verdict"]), (1, "inbound_unexpected"))
        self.assertFalse(any(isinstance(e, tuple) for e in FakeSMTP.log))

    def test_deferred_is_not_accepted(self):
        FakeSMTP.greylist = True
        summary, details = ib.run(self.s, "p@x.invalid", ["b@one.invalid"], [], [])
        self.assertEqual((summary["deferred"], summary["verdict"]), (1, "inbound_unexpected"))
        self.assertEqual(details[0]["result"], "data_deferred")

    def test_retry_resends_the_same_message(self):
        FakeSMTP.greylist = True
        sent = []
        real = FakeSMTP.data

        def data(fake, text):
            sent.append(text)
            if len(sent) == 2:
                FakeSMTP.greylist = False
            return real(fake, text)
        FakeSMTP.data = data
        self.addCleanup(setattr, FakeSMTP, "data", real)
        waits = []
        summary, details = ib.run(self.s, "p@x.invalid", ["b@one.invalid"], [], [], retries=2, wait=1,
                                  sleep=waits.append)
        self.assertEqual((summary["verdict"], summary["retried"], details[0]["attempts"]),
                         ("inbound_as_expected", 1, 2))
        self.assertEqual(sent[0], sent[1])
        self.assertEqual(waits, [1])

    def test_starttls_required(self):
        FakeSMTP.tls = False
        with self.assertRaises(ib.ProbeRefused):
            ib.run(self.s, "p@x.invalid", ["a@one.invalid"], [], [])

    def test_cli_refuses_non_lab_host_and_empty(self):
        self.assertEqual(miabmig.main(["inbound-smtp-test", "--host", "mx.example.com", "--recipient", "a@b.c"]), 3)
        self.assertEqual(miabmig.main(["inbound-smtp-test", "--host", "mail.lab.test"]), 3)


if __name__ == "__main__":
    unittest.main()
