Command-line interface
======================

Installing the package also installs a ``s7commplus`` command, a thin wrapper
around :class:`~s7commplus.Client` for the common field tasks. Each command that
talks to a PLC, which today is every command below, takes the connection
options after the command name: ``--host`` (required), ``--port``, ``--timeout``
(seconds for the connection setup, default 5; raise it on a slow link such as a
VPN, where a TLS handshake alone can take several seconds), the password
and ``--username`` options described below, and the TLS options ``--tls``, ``--tls-ca``,
``--tls-cert``, ``--tls-key``, ``--tls-cert-fingerprint`` (alias ``--pin``) and
``--tls-insecure``.
``s7commplus COMMAND --help`` lists them all.

``--connection-type`` chooses the client role the connection presents: ``hmi``
(the default), ``es`` (engineering station, the role TIA Portal uses) or ``pg``
(programming device). It is passed to :meth:`~s7commplus.Client.connect` as
``connection_type``. A tester reported that an access-level password a PLC
refused over ``hmi`` was accepted in TIA Portal over ``es``; this has not been
checked on other PLCs or firmware, so try ``es`` if a password is refused:

.. code-block:: console

   s7commplus state --host 192.168.1.10 --pin 3f1a...c09e --connection-type es --ask-password

TLS
---

TLS needs ``--tls-ca`` or ``--pin`` to check the PLC certificate, or
``--tls-insecure`` to accept any. These, ``--tls-cert`` and ``--tls-key`` imply
``--tls``: asking for a certificate check never leaves the connection in
plaintext. ``--tls-cert`` and ``--tls-key`` must be given together. With TLS the
PLC certificate's SHA-256 fingerprint is printed to stderr on connect, so you
can copy it into ``--pin``. Use ``--tls-insecure`` to read it once, on a network
you trust: with it someone on the network can pose as the PLC and read the
password.

.. code-block:: console

   s7commplus state --host 192.168.1.10 --tls-insecure
   s7commplus state --host 192.168.1.10 --tls-ca plc-ca.pem
   s7commplus state --host 192.168.1.10 --pin 3f1a...c09e

Passwords
---------

The password is never logged or echoed. Give it in one of these ways, which do
not put it on the command line:

.. code-block:: console

   export S7COMMPLUS_PASSWORD='...'      # read when no password option is given
   s7commplus read --host 192.168.1.10 DB1.Count

   s7commplus read --host 192.168.1.10 --ask-password DB1.Count   # prompts

``--ask-password`` prompts on the terminal without echoing and takes precedence
over ``S7COMMPLUS_PASSWORD``; an empty variable means no password.
``--password VALUE`` also works and overrides the variable (it cannot be combined
with ``--ask-password``), but other users on the machine can see it in the
process list and it stays in the shell history, so keep it for throwaway test
setups.

User logins
-----------

A PLC set up with local user management (UMAC) takes a user name with the
password. Give it with ``--username NAME`` or the ``S7COMMPLUS_USERNAME``
environment variable (``--username`` wins; ``--username ''`` means none). A user
login uses the new legitimation exchange, so it needs TLS; a PLC whose firmware
only knows the legacy exchange refuses it, and the command exits with 1.

With a user name and no password from the options above, the command prompts for
the password, without echoing, when it runs on a terminal; without a terminal
that is a usage error (exit 2):

.. code-block:: console

   s7commplus info --host 192.168.1.10 --pin 3f1a...c09e --username operator   # prompts

   export S7COMMPLUS_USERNAME=operator S7COMMPLUS_PASSWORD='...'
   s7commplus db-read --host 192.168.1.10 --pin 3f1a...c09e 1 0 4

Browse and read
---------------

.. code-block:: console

   s7commplus browse --host 192.168.1.10
   s7commplus browse --host 192.168.1.10 --json
   s7commplus read --host 192.168.1.10 DB1.Motor.Speed DB1.Count

``browse`` lists each tag as ``name``, wire data type and access sequence.
``read`` decodes each scalar value; ``--json`` emits machine-readable output.
JSON output is strict: raw bytes are hex strings, and a ``REAL``/``LREAL`` that
holds NaN or an infinity, which JSON cannot represent, is ``null``.

Write
-----

.. code-block:: console

   s7commplus write --host 192.168.1.10 DB1.Motor.Speed --real 1.5
   s7commplus write --host 192.168.1.10 DB1.Count --dint 70000
   s7commplus write --host 192.168.1.10 DB1.Flags --hex 0xA1,0x02

A write requires exactly one value encoding: ``--bool``, ``--int`` (2 bytes),
``--dint`` (4 bytes), ``--real`` (4 bytes), ``--string``, or ``--hex`` for raw
big-endian bytes. A value outside the type's range is refused before connecting.
The option must also match the tag's type: the library checks that once
connected, and refuses for example ``--int`` (2 bytes) for a ``REAL`` tag with
exit status 1.

Raw data blocks and state
-------------------------

.. code-block:: console

   s7commplus db-read --host 192.168.1.10 --port 102 1 0 16
   s7commplus db-write --host 192.168.1.10 1 0 --hex deadbeef
   s7commplus state --host 192.168.1.10

``db-read`` prints hex and ``db-write`` takes ``--hex``. ``state`` prints
``RUN``, ``STOP`` or ``UNKNOWN``.

PLC information
---------------

.. code-block:: console

   s7commplus info --host 192.168.1.10
   s7commplus info --host 192.168.1.10 --pin 3f1a...c09e --json

``info`` prints the module and its name in the TIA project, the article number,
the full firmware version (``V4.5.2``), the hardware revision, the serial number,
the plant designation, location, installation date and additional information
set in the hardware configuration, the CPU state, the cycle time, the memory in
use, the protocol version, TLS and
the certificate fingerprint, the SessionKey in use, the protection level and the
OMS versions. The identification comes from ``Client.read_identification()``;
a field the PLC refuses to a session without a password is left out (``null``
with ``--json``), and the article number and firmware then fall back to the
device string the PLC sends at connect (for example
``1;6ES7 512-1SK01-0AB0;V1.8``). ``Client.device_info`` and
``Client.session_key_fingerprint`` give the rest in code.

PLC clock
---------

.. code-block:: console

   s7commplus time --host 192.168.1.10
   s7commplus time --host 192.168.1.10 --set now
   s7commplus time --host 192.168.1.10 --set 2026-12-01T12:00:00+01:00

``time`` prints the PLC's clock in UTC, as ISO 8601. ``--set`` first sets it,
to this computer's clock with ``now`` or to the time given, which must carry
its UTC offset: the PLC keeps its clock in UTC.

Logging
-------

``-v`` (``--verbose``), given before the command, sends the library's log
records to stderr at INFO level; ``-vv`` adds DEBUG, which logs every protocol
frame in hex. Without it the command prints only the library's warnings, as
before. Stdout carries only the requested data either way, so ``--json`` output
stays parseable.

.. code-block:: console

   s7commplus -v state --host 192.168.1.10
   s7commplus -vv db-read --host 192.168.1.10 1 0 16 2> s7commplus-debug.log

.. warning::

   DEBUG output contains the raw frames: the data read and written, the session
   setup and the password legitimation exchange, which in the legacy
   legitimation mode is enough to test password guesses offline. The password
   itself is never logged. Review a DEBUG log before you share it, and do not
   post it publicly as it is.

Exit status
-----------

``0``
   Success.
``1``
   The operation failed: a connection, protocol, TLS, certificate or
   authentication error, a certificate or key file that cannot be loaded, a
   value the library could not encode or decode once connected, or a PLC that
   rejected a read or write (including any tag ``read`` could not read).
``2``
   Usage error: invalid arguments or values, found before connecting, a missing
   certificate or key file, or an unknown tag.
``130``
   Interrupted.

Only the checks of the arguments made before connecting, and an unknown tag
name, give status 2. An error the library raises once the connection is open,
including a ``ValueError``, gives status 1 with its message, for example
``write --int`` to a ``REAL`` tag (``REAL requires 4 encoded bytes, got 2``).

Adding a command
----------------

The tool is the ``s7commplus.cli`` package, and ``python -m s7commplus.cli``
runs it without the console script. Each command is one module of the package
(``browse.py``, ``read.py``, ``write.py``, ``db_read.py``, ``db_write.py`` and
``state.py``) with a ``register(subparsers)`` function that adds the command's
subparser and sets its handler; ``COMMANDS`` in ``s7commplus/cli/__init__.py``
lists the modules in the order ``--help`` shows them. What the commands share
(the connection options, the password, JSON output, error reporting and the
exit codes) is in ``s7commplus/cli/_common.py``.

A command builds its subparser with ``add_command()``, which gives it the exit
status help but no connection options. A command that talks to a PLC then calls
``add_connection_options(parser)``, which adds ``--host`` (required), ``--port``,
the TLS and the password options and the password help, and opens the
connection with ``open_client(args)``. A command without a PLC leaves both out
and needs no ``--host``.
