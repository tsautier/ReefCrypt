"""Third IRC client for the AEAD scenarios: replays and tampers a captured frame.

Usage: python mallory.py <port> <channel> <frame>
Joins <channel> as "Mallory", sends the frame unchanged (replay) and then a copy
with one altered character (tampered tag), and quits.
"""
import socket
import sys
import time

port, channel, frame = int(sys.argv[1]), sys.argv[2], sys.argv[3]
if len(sys.argv) != 4 or not frame.startswith("+FISH-AEAD1 ") or len(frame) < 40:
    sys.exit("mallory.py: expected one complete \"+FISH-AEAD1 <payload>\" frame argument")
s = socket.create_connection(("127.0.0.1", port))


def tx(line):
    s.sendall((line + "\r\n").encode())


tx("NICK Mallory")
tx("USER m 0 * :m")
time.sleep(0.5)
tx("JOIN " + channel)
time.sleep(0.5)
tx(f"PRIVMSG {channel} :{frame}")                      # replay
c = frame[-5]
tampered = frame[:-5] + ("A" if c != "A" else "B") + frame[-4:]
tx(f"PRIVMSG {channel} :{tampered}")                   # altered tag
time.sleep(0.5)
tx("QUIT")
s.close()
