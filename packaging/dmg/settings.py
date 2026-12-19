# dmgbuild settings for the release disk image (scripts/make-dmg.sh): the app on the left, the
# Applications link on the right, the background from background.swift behind them. dmgbuild
# writes the window layout itself (no Finder scripting), so this works on a CI runner too.
#
# Defines (-D): app = path to the .app, background = path to background.png (background@2x.png
# next to it is picked up for Retina).
import os
import plistlib

app = defines["app"]  # noqa: F821 (dmgbuild provides `defines`)
name = os.path.basename(app)

files = [app]
symlinks = {"Applications": "/Applications"}
# No hide_extensions: it sets Finder info on the bundle, and codesign --strict then rejects the app.

format = "ULFO"
filesystem = "HFS+"

# The volume icon: the app's own icon, if the bundle has an .icns.
with open(os.path.join(app, "Contents", "Info.plist"), "rb") as f:
    icon_file = plistlib.load(f).get("CFBundleIconFile")
if icon_file:
    icns = os.path.join(app, "Contents", "Resources", icon_file if icon_file.endswith(".icns") else icon_file + ".icns")
    if os.path.exists(icns):
        icon = icns

background = defines["background"]  # noqa: F821
window_rect = ((200, 140), (640, 400))
default_view = "icon-view"
show_status_bar = False
show_tab_view = False
show_toolbar = False
show_pathbar = False
show_sidebar = False
show_icon_preview = False

icon_size = 128
text_size = 13
arrange_by = None
icon_locations = {
    name: (170, 190),
    "Applications": (470, 190),
}
