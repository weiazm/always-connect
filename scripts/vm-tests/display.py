"""One sharp guest screen on every host: 1024x768 points on 2048x1536 pixels.

Tart sizes a macOS guest's display in points after the density of the host's
main screen, so an ordinary external monitor halved the pixels and every case
that reads the screen failed. In pixels the size is fixed, but Tart then says
72 dots per inch. Its own copy here loads guest-density, which says 220.
"""

from contextlib import suppress
import hashlib
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile

POINTS = (1024, 768)
PIXELS = (2 * POINTS[0], 2 * POINTS[1])
MODE = f"{POINTS[0]}x{POINTS[1]}@{PIXELS[0]}x{PIXELS[1]}"
SOURCE = Path(__file__).with_name("guest-density.m")


def runner(tart, work):
    """The copy that boots guests and the environment it needs. Everything
    else goes on using the original, which stays untouched."""
    bundle = tart.parents[2]
    digest = hashlib.sha256(SOURCE.read_bytes() + tart.read_bytes()).hexdigest()[:12]
    home = work / f"tart-display-{digest}"
    library = home / "guest-density.dylib"
    copy = home / bundle.name / tart.relative_to(bundle)
    if not home.is_dir():
        build = Path(tempfile.mkdtemp(prefix=".tart-display.", dir=work))
        try:
            subprocess.run(("/usr/bin/xcrun", "clang", "-dynamiclib", "-fobjc-arc", "-framework", "Foundation",
                            "-framework", "Virtualization", SOURCE, "-o", build / library.name), check=True, timeout=60)
            subprocess.run(("/bin/cp", "-c", "-R", bundle, build / bundle.name), check=True, timeout=60)
            # Only what booting a guest needs: no networking right, and the
            # hardened runtime would refuse the library.
            entitlements = build / "entitlements.plist"
            entitlements.write_bytes(plistlib.dumps({"com.apple.security.virtualization": True}))
            subprocess.run(("/usr/bin/codesign", "--force", "--sign", "-", "--entitlements", entitlements,
                            build / bundle.name), check=True, capture_output=True, timeout=60)
            # Two guests may start together: the first complete copy counts.
            with suppress(OSError):
                build.rename(home)
        finally:
            shutil.rmtree(build, ignore_errors=True)
    return copy, {"DYLD_INSERT_LIBRARIES": str(library)}
