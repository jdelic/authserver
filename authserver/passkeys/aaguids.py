"""
Names of common passkey providers. Not proof of anything: we don't request attestation, so an authenticator can send any
AAGUID, and browsers may remove it.

Names: https://github.com/passkeydeveloper/passkey-authenticator-aaguids. Key protection of Windows Hello: FIDO Metadata
Service.
"""
from typing import Dict, NamedTuple, Optional
from uuid import UUID


class PasskeyProvider(NamedTuple):
    name: str
    # None if the provider doesn't tell
    hardware_backed: Optional[bool]


PROVIDERS = {
    UUID("08987058-cadc-4b81-b6e1-30de50dcbe96"): PasskeyProvider("Windows Hello", True),
    UUID("9ddd1817-af5a-4672-a2b9-3e3dd95000a9"): PasskeyProvider("Windows Hello", True),
    UUID("6028b017-b1d4-4c02-b4b3-afcdafc96bb2"): PasskeyProvider("Windows Hello", False),
    UUID("adce0002-35bc-c60a-648b-0b25f1f05503"): PasskeyProvider("Chrome on Mac", None),
    UUID("771b48fd-d3d4-4f74-9232-fc157ab0507a"): PasskeyProvider("Edge on Mac", None),
    UUID("fbfc3007-154e-4ecc-8c0b-6e020557d7bd"): PasskeyProvider("Apple Passwords", None),
    UUID("dd4ec289-e01d-41c9-bb89-70fa845d4bf2"): PasskeyProvider("iCloud Keychain", None),
    UUID("ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4"): PasskeyProvider("Google Password Manager", None),
    UUID("53414d53-554e-4700-0000-000000000000"): PasskeyProvider("Samsung Pass", None),
    UUID("d3452668-01fd-4c12-926c-83a4204853aa"): PasskeyProvider("Microsoft Password Manager", None),
    UUID("bada5566-a7aa-401f-bd96-45619a55120d"): PasskeyProvider("1Password", False),
    UUID("d548826e-79b4-db40-a3d8-11116f7e8349"): PasskeyProvider("Bitwarden", False),
    UUID("531126d6-e717-415c-9320-3d9aa6981239"): PasskeyProvider("Dashlane", False),
    UUID("f3809540-7f14-49c1-a8b3-8f813b225541"): PasskeyProvider("Enpass", False),
    UUID("fdb141b2-5d84-443e-8a35-4698c205a502"): PasskeyProvider("KeePassXC", False),
    UUID("eaecdef2-1c31-5634-8639-f1cbd9c00a08"): PasskeyProvider("KeePassDX", False),
    UUID("0ea242b4-43c4-4a1b-8b17-dd6d0b6baec6"): PasskeyProvider("Keeper", False),
    UUID("b78a0a55-6ef8-d246-a042-ba0f6d55050c"): PasskeyProvider("LastPass", False),
    UUID("b84e4048-15dc-4dd0-8640-f4f60813c8af"): PasskeyProvider("NordPass", False),
    UUID("50726f74-6f6e-5061-7373-50726f746f6e"): PasskeyProvider("Proton Pass", False),
}  # type: Dict[UUID, PasskeyProvider]
