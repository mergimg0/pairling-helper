cask "pairling" do
  arch arm: "arm64", intel: "x86_64"

  version "0.4.2"
  sha256 "64170b6bb3bd9d5d58d42096cfa2d0f1b7970acd20339dfc3ffb4c933e868339"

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
