"""Constants for the barcode lookup, shared by the web app and the egress helper.

No imports from doom: the helper runs without any of web's configuration or secrets.
"""

import re

BARCODE_RE = re.compile(r"^[0-9]{8,14}$")
BARCODE_MAX = 14

#: Providers for the optional lookup. A dict in code, never a request
#: parameter: the user supplies the barcode, never the destination (T-40).
BARCODE_PROVIDERS = {
    "openfoodfacts": {
        "label": "Open Food Facts",
        "url": "https://world.openfoodfacts.org/api/v2/product/{barcode}.json",
        "note": "Open data, no account needed. Food and household goods.",
    },
    "upcitemdb": {
        "label": "UPCitemdb (trial)",
        "url": "https://api.upcitemdb.com/prod/trial/lookup?upc={barcode}",
        "note": "General merchandise. Rate limited.",
    },
}

#: Bounds on the outbound call. A hostile or merely broken upstream must not be
#: able to hold a worker open or stream us out of memory (T-41).
LOOKUP_CONNECT_TIMEOUT = 3.0
LOOKUP_READ_TIMEOUT = 5.0
LOOKUP_MAX_BYTES = 256 * 1024

#: The longest product name taken from a provider. Equal to doom.validation.ITEM_NAME_MAX,
#: which a test checks, because the helper may not import doom to read it.
ITEM_NAME_MAX = 120
