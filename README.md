# GopherS Lobby Prototype

Experimental lobby and phonebook prototype for EBEC, kept on a separate branch from `main`.

## Status
- Early prototype parked until hardware/RAM issues addressed.
- Uses placeholder IPs and non production TLS configuration.

## Overview
- `GophersLobbyServer.cs` & `LobbyPhonebookClient.cs`: TLS-wrapped GopherS roster/phonebook flow on port `7070` with active presence and stale-client expiration.
