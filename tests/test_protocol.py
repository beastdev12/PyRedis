"""Unit tests for the RESP2 protocol parser and encoder."""

from __future__ import annotations

import unittest

from pyredis.protocol import ProtocolError, RESPEncoder, RESPError, RESPParser


class TestRESPParser(unittest.TestCase):
    def test_simple_string(self) -> None:
        parser = RESPParser()
        parser.feed(b"+OK\r\n")
        ok, value = parser.parse_one()
        self.assertTrue(ok)
        self.assertEqual(value, "OK")
        self.assertEqual(parser.buffer_size, 0)

    def test_error_frame(self) -> None:
        parser = RESPParser()
        parser.feed(b"-ERR unknown command\r\n")
        ok, value = parser.parse_one()
        self.assertTrue(ok)
        self.assertIsInstance(value, RESPError)
        self.assertEqual(str(value), "ERR unknown command")

    def test_integer_frame(self) -> None:
        parser = RESPParser()
        parser.feed(b":10450\r\n")
        ok, value = parser.parse_one()
        self.assertTrue(ok)
        self.assertEqual(value, 10450)

    def test_bulk_string_and_null_bulk_string(self) -> None:
        parser = RESPParser()
        parser.feed(b"$7\r\nPyRedis\r\n$-1\r\n")
        frames = parser.parse_all()
        self.assertEqual(frames, [b"PyRedis", None])

    def test_array_command(self) -> None:
        parser = RESPParser()
        parser.feed(b"*2\r\n$4\r\nLLEN\r\n$6\r\nmylist\r\n")
        ok, value = parser.parse_one()
        self.assertTrue(ok)
        self.assertEqual(value, [b"LLEN", b"mylist"])

    def test_fragmented_tcp_packets(self) -> None:
        parser = RESPParser()
        parser.feed(b"*2\r\n$3\r\nGET")
        ok, value = parser.parse_one()
        self.assertFalse(ok)
        self.assertIsNone(value)
        # Buffer must remain intact until rest of packet arrives
        self.assertGreater(parser.buffer_size, 0)

        parser.feed(b"\r\n$4\r\nna")
        ok, _ = parser.parse_one()
        self.assertFalse(ok)

        parser.feed(b"me\r\n")
        ok, value = parser.parse_one()
        self.assertTrue(ok)
        self.assertEqual(value, [b"GET", b"name"])
        self.assertEqual(parser.buffer_size, 0)

    def test_inline_command_parsing(self) -> None:
        parser = RESPParser()
        parser.feed(b'SET greeting "hello world"\r\nPING\r\n')
        frames = parser.parse_all()
        self.assertEqual(frames, [[b"SET", b"greeting", b"hello world"], [b"PING"]])

    def test_malformed_resp_raises_protocol_error(self) -> None:
        parser = RESPParser()
        parser.feed(b":notanint\r\n")
        with self.assertRaises(ProtocolError):
            parser.parse_one()

        parser2 = RESPParser()
        parser2.feed(b"$3\r\nabcXX")
        with self.assertRaises(ProtocolError):
            parser2.parse_one()

    def test_encoder_round_trip(self) -> None:
        wire = RESPEncoder.command("SET", "token", "abc123xyz!")
        self.assertEqual(wire, b"*3\r\n$3\r\nSET\r\n$5\r\ntoken\r\n$10\r\nabc123xyz!\r\n")
        parser = RESPParser()
        parser.feed(wire)
        ok, decoded = parser.parse_one()
        self.assertTrue(ok)
        self.assertEqual(decoded, [b"SET", b"token", b"abc123xyz!"])


if __name__ == "__main__":
    unittest.main()
