APP="WebScarab"
create-dmg \
  --volname "$APP Installer" \
  --window-pos 200 120 \
  --window-size 600 300 \
  --icon-size 100 \
  --icon "$APP.app" 175 120 \
  --hide-extension "$APP.app" \
  --app-drop-link 425 120 \
  "$APP.dmg" \
  "$PWD/release"
