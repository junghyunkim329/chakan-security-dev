"""Exercise kernel access checks before the first legitimate Gateway session."""
import errno
import os
import socket
import sys
from pathlib import Path


def check(endpoint, group_access):
    # The workspace UID with normal groups cannot reserve an entry or connect.
    # A second test process is granted socket access only, isolating the
    # worker's independent SO_PEERCRED rejection from filesystem permissions.
    probe = endpoint.with_name('permission-probe')
    try:
        with probe.open('x'):
            pass
    except PermissionError:
        pass
    else:
        probe.unlink()
        raise AssertionError('workspace can create runtime entries')
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.settimeout(2)
        if group_access:
            client.connect(str(endpoint))
            assert client.recv(1) == b'', 'unexpected UID was not disconnected'
        else:
            assert client.connect_ex(str(endpoint)) == errno.EACCES


if __name__ == '__main__':
    check(Path(sys.argv[1]), sys.argv[2] == 'socket-group')
