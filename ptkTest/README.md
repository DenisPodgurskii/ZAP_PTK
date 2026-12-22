# PTK test add-on

Test app and integration tests for the OWASP PTK add-on. Not released, it is only for testing.

The add-on plugs the test app into the test server of the Dev add-on, which only runs when ZAP is run in
dev mode, so ZAP has to be run in dev mode (e.g. with `-dev`, or from source) for the test app to be available.

## Test app

`http://localhost:9091/ptk/` has a deliberately vulnerable page, which reads the `q` parameter of the hash
route (e.g. `#/search?q=hello`) and writes it to `innerHTML` and `document.cookie`, so that PTK raises:

* SAST - Cookie Manipulation (220001) and DOM XSS (220000), the latter is not enabled by default.
* IAST - DOM XSS (210000).
* DAST - SPA hash-based DOM XSS (200007).

## Alert check

`org.zaproxy.addon.ptktest.PtkAlertCheck.check(pluginId...)` checks that the session has at least one
alert for each of the given scan rule IDs. It throws if it does not, and otherwise returns a report.
It is needed for the IAST and DAST alerts, which the Automation Framework activeScan job alert tests do
not consider, as they are not raised by the active scan itself. The SAST alerts have the passive source
so they can be checked with the passiveScan-wait job alert tests.

## Integration tests

The Automation Framework plans are in `src/main/zapHomeFiles/integration-tests/ptk/plans/`, they need the
Automation Framework, Passive Scanner, Scripts and Graal.js add-ons, and the browsers they use.
