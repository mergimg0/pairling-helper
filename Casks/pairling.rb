cask "pairling" do
  arch arm: "arm64", intel: "x86_64"

  version "0.4.14"
  sha256 arm:   "194e50148b3fc7f2dd312809b5813a97ffbaf8322bb085cc252691c55b817380",
         intel: "a83b758398d1a4c55126a668df1382d4c1abdc46df2d8ea9470a6b32a4d14c1b"

  url "https://github.com/mergimg0/pairling-helper/releases/download/v#{version}/Pairling-#{version}-#{arch}.dmg",
      verified: "github.com/mergimg0/pairling-helper/"
  name "Pairling"
  desc "Private Mac companion for controlling local AI coding agents from iPhone and iPad"
  homepage "https://pairling.dev"

  livecheck do
    url "https://github.com/mergimg0/pairling-helper/releases/latest/download/appcast-arm64.xml"
    strategy :sparkle, &:short_version
  end

  auto_updates true
  depends_on macos: ">= :tahoe"

  app "Pairling.app"
  binary "#{appdir}/Pairling.app/Contents/Resources/runtime/bin/pairling"

  zap trash: [
    "~/Library/Application Support/Pairling",
    "~/Library/Logs/Pairling",
    "~/Library/Preferences/dev.pairling.safety.plist",
  ]
end
