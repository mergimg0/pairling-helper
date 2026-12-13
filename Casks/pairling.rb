cask "pairling" do
  arch arm: "arm64", intel: "x86_64"

  version "0.4.10"
  sha256 "1c9234337c233eb4ef58725c253dba7bc5cb7af7fd754329da2f6415d1b736f9"

  url "https://github.com/mergimg0/pairling-helper/releases/download/v#{version}/Pairling-#{version}-#{arch}.dmg",
      verified: "github.com/mergimg0/pairling-helper/"
  name "Pairling"
  desc "Private Mac companion for controlling local AI coding agents from iPhone and iPad"
  homepage "https://pairling.dev"

  livecheck do
    url "https://github.com/mergimg0/pairling-helper/releases/latest/download/appcast.xml"
    strategy :sparkle, &:short_version
  end

  auto_updates true
  depends_on macos: ">= :sequoia"

  app "Pairling.app"
  binary "#{appdir}/Pairling.app/Contents/Resources/runtime/bin/pairling"

  zap trash: [
    "~/Library/Application Support/Pairling",
    "~/Library/Logs/Pairling",
    "~/Library/Preferences/dev.pairling.safety.plist",
  ]
end
