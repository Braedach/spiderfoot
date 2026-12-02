"""install_external_resolver() replaces socket functions for the whole process; uninstall puts them back."""
import socket

from spiderfoot.sflib.dns_override import install_external_resolver, uninstall_external_resolver


def test_install_then_uninstall_restores_the_socket_functions():
    before = (socket.getaddrinfo, socket.gethostbyname, socket.gethostbyname_ex)
    install_external_resolver("203.0.113.53")
    assert socket.getaddrinfo is not before[0]
    uninstall_external_resolver()
    assert (socket.getaddrinfo, socket.gethostbyname, socket.gethostbyname_ex) == before
