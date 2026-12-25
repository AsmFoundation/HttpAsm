#!/usr/bin/env python3
"""servers.py - the servers of .NET's tests, made to understand a client that is not .NET's own.

    servers.py FOLDER OUT        FOLDER: src/libraries/Common/tests/System/Net/Http/ of the clone; OUT: where the changed copies go

These servers were written with one client in mind and rely on what it happens to do. What they ask for, no RFC does, and HttpAsm's client does otherwise:

    Http3LoopbackConnection.cs  takes a client's SETTINGS for wrong when there is more than one setting in it. HttpAsm's has a second one, of the identifiers that are reserved so that a server learns to ignore what it does
                                not know (RFC 9114, 7.2.4.1). The copy ignores those.
    Http2LoopbackConnection.cs  reads a request's fields without a table of the connection's own: a field that the client put into the table and names by its number (RFC 7541, 2.3.2) is out of its bounds. The copy has the table.
    QPackTestDecoder.cs         reads a request's strings over HTTP/3 only where they are not in Huffman's code (RFC 9204, 4.1.2). The copy decodes them, with the decoder that the HTTP/2 server has.
    Http2LoopbackConnection.cs, Http3LoopbackStream.cs
                                send an answer's field names as a test wrote them, "Set-Cookie". Over HTTP/2 and HTTP/3 a name has no upper-case letters, and an answer that has some is malformed (RFC 9113, 8.2.1; RFC 9114, 4.2):
                                HttpAsm's client refuses it, .NET's takes it. The copies send lower case.
    Http2LoopbackConnection.cs  takes a client's WINDOW_UPDATE for a frame that a test did not expect, unless the test said that it passes over them. When a client gives credit is its own affair (RFC 9113, 6.9): .NET's does so once
                                an eighth of a window was read, HttpAsm's with a read, for what that has room for. The copy passes over them all, behind the first that opens the connection's window, but in a process with
                                HTTPASM_SUITE_WINDOWS=seen: run.sh has it for the two classes whose tests count them.

The copies are what both handlers are tested with, so .NET's own goes through the same changes. Three of its tests do not pass any more, and are compared with nothing: they look for an upper-case letter in a field's name over HTTP/2 or HTTP/3. Every text that is changed has to be in its file exactly as often as said here: a newer .NET that moved it stops the build and does not
pass by unnoticed."""
import os
import sys

# File: a list of (what is there, what stands there instead, how often it is there).
CHANGES = {
    'Http3LoopbackConnection.cs': [
        ('Assert.Single(settings);', 'Assert.Single(settings, setting => (setting.settingId - 0x21) % 0x1f != 0);', 1),
    ],
    'Http3LoopbackStream.cs': [
        ('QPackTestEncoder.EncodeHeader(buffer.AsSpan(bytesWritten), header.Name, header.Value,', 'QPackTestEncoder.EncodeHeader(buffer.AsSpan(bytesWritten), header.Name.ToLowerInvariant(), header.Value,', 1),
    ],
    'QPackTestDecoder.cs': [
        ('''            if (huffman)
            {
                throw new Exception("Huffman coding not yet supported.");
            }

            (int varIntLength, int stringLength) = DecodeInteger(buffer, prefixMask);
''', '''            (int varIntLength, int stringLength) = DecodeInteger(buffer, prefixMask);
            if (huffman)
            {
                // The shortest code has five bits, so twice the octets are room enough.
                byte[] decoded = new byte[stringLength * 2];
                int decodedLength = HuffmanDecoder.Decode(buffer.Slice(varIntLength, stringLength), decoded);
                return (varIntLength + stringLength, Encoding.ASCII.GetString(decoded, 0, decodedLength));
            }

''', 1),
    ],
    'Http2LoopbackConnection.cs': [
        # A head that a test takes as a frame, without a look at its fields: they are read all the same, for the table.
        ('''                Assert.Equal(FrameFlags.EndStream, frame.Flags & FrameFlags.EndStream);
            }
            return (HeadersFrame)frame;
''', '''                Assert.Equal(FrameFlags.EndStream, frame.Flags & FrameFlags.EndStream);
            }
            for (int i = 0; i < ((HeadersFrame)frame).Data.Length;)
            {
                i += DecodeHeader(((HeadersFrame)frame).Data.Span.Slice(i)).bytesConsumed;
            }
            return (HeadersFrame)frame;
''', 1),
        ('HPackEncoder.EncodeHeader(headerData.Name, headerData.Value,', 'HPackEncoder.EncodeHeader(headerData.Name.ToLowerInvariant(), headerData.Value,', 1),
        ('''            Assert.Equal(FrameType.WindowUpdate, receivedFrame.Type);
            Assert.Equal(FrameFlags.None, receivedFrame.Flags);
            Assert.Equal(0, receivedFrame.StreamId);
            return clientSettingsFrame;
''', '''            Assert.Equal(FrameType.WindowUpdate, receivedFrame.Type);
            Assert.Equal(FrameFlags.None, receivedFrame.Flags);
            Assert.Equal(0, receivedFrame.StreamId);
            _ignoreWindowUpdates |= Environment.GetEnvironmentVariable("HTTPASM_SUITE_WINDOWS") != "seen";
            return clientSettingsFrame;
''', 1),
        ('''        private static HttpHeaderData GetHeaderForIndex(int index)
        {
            return s_staticTable[index - 1];
        }
''', '''        // The fields that the client put into the connection's table, the newest first, and their size as RFC 7541 (4.1) counts it.
        private readonly List<HttpHeaderData> _table = new List<HttpHeaderData>();
        private int _tableSize;

        private HttpHeaderData GetHeaderForIndex(int index)
        {
            return index <= s_staticTable.Length ? s_staticTable[index - 1] : _table[index - 1 - s_staticTable.Length];
        }

        // A field comes in at the front, and the oldest ones go until 4,096 octets hold the rest (RFC 7541, 4.4): the size that is agreed on without a word, and no test names another.
        private void AddToTable(HttpHeaderData field)
        {
            _table.Insert(0, field);
            _tableSize += field.Name.Length + field.Value.Length + HttpHeaderData.RfcOverhead;
            while (_tableSize > 4096)
            {
                HttpHeaderData oldest = _table[_table.Count - 1];
                _tableSize -= oldest.Name.Length + oldest.Value.Length + HttpHeaderData.RfcOverhead;
                _table.RemoveAt(_table.Count - 1);
            }
        }
''', 1),
        ('private static (int bytesConsumed, HttpHeaderData headerData) DecodeLiteralHeader(', 'private (int bytesConsumed, HttpHeaderData headerData) DecodeLiteralHeader(', 1),
        ('private static (int bytesConsumed, HttpHeaderData headerData) DecodeHeader(', 'private (int bytesConsumed, HttpHeaderData headerData) DecodeHeader(', 1),
        ('''                return DecodeLiteralHeader(headerBlock, 0b00111111);
''', '''                (int literalLength, HttpHeaderData literal) = DecodeLiteralHeader(headerBlock, 0b00111111);
                AddToTable(literal);
                return (literalLength, literal);
''', 1),
    ],
}


def main():
    """Writes a changed copy of each file that CHANGES names.

    Returns:
        The exit status: 0 when every change was made, 1 when a text was not there as often as it has to be (said on standard error).
    """
    folder, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    for name, changes in CHANGES.items():
        with open(os.path.join(folder, name), encoding='utf-8-sig', newline='') as source:
            text = source.read().replace('\r\n', '\n')
        for old, new, times in changes:
            if text.count(old) != times:
                print(f'servers.py: {name} has {text.count(old)} times what it should have {times} times: {old.strip().splitlines()[0]}', file=sys.stderr)
                return 1
            text = text.replace(old, new)
        with open(os.path.join(out, name), 'w', encoding='utf-8', newline='\n') as copy:
            copy.write(text)
    return 0


if __name__ == '__main__':
    sys.exit(main())
