# FMODD TCM24 experimental browser build (FM24)

This is **not the original signed FMODD application**, and it does not include
the .NET WebView2 desktop window. The package starts the local FMODD server
and opens its original web interface in the browser.

## Where to obtain the experimental build

1. Open Actions → **FMODD TCM24 experimental browser EXE**.
2. Select a successful workflow run on `feature/tcm-logo-index`.
3. Download artifact `FMODD-TCM24-Experimental-Browser-Windows`.
4. Extract the **whole** ZIP into its own folder. Do not copy just the EXE.

If the workflow is red, missing, or still running, no validated package exists.

## Testing

1. Back up your FM24 saves before testing anything that writes to game memory.
2. Close the **official FMODD**, which otherwise may conflict with the game connection.
3. Start Football Manager 2024 and open your save.
4. Launch `FMODD-TCM24-Experimental.exe` from the extracted folder.
5. The local browser page opens at `http://127.0.0.1:7857`.
6. Use Connect/Refresh and open the betting fixtures. Verify the crest matches
   the actual club (especially reserves/B teams).
7. Close the console to stop the server. Keep the official FMODD installation.

The experimental browser app keeps its own data at
`%USERPROFILE%\Documents\FMODD-TCM24-Experimental`, *not* the original wallet
or account directory. Bets and account state in the test build are therefore
independent from the official application.

TCM24 graphics default to
`%USERPROFILE%\Documents\Sports Interactive\Football Manager 2024\graphics`.
If this is wrong, set `FMODD_LOGO_GRAPHICS_ROOT` to the actual graphics folder.

For a quick read-only check, open
`http://127.0.0.1:7857/api/club-logo-status` while the test app is running.

**Unverified areas:** Windows Defender may warn about the unsigned prototype;
full FM24 game connection and on-screen badges require local testing. Build
success and local HTTP smoke testing do not prove live-save support.
