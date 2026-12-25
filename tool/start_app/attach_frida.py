"""Attaches Frida to the process with the given number for 10 seconds."""
import sys
import time

import frida

session = frida.attach(int(sys.argv[1]))
script = session.create_script("send(Process.id);")
script.on("message", lambda message, data: print(message, flush=True))
script.load()
time.sleep(10)
session.detach()
