"""Network Scanner: authorized host discovery and TCP port scanning, stored per organization.

``security`` decides what may be scanned, ``engine`` does the network work, ``worker`` runs scans in the
background and saves results, and ``models`` holds the tables. The HTTP routes are in
``backend/routes/network_scanner.py``.
"""
