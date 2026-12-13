cask "pairling" do
  arch arm: "arm64", intel: "x86_64"

  version "0.4.0"
  sha256 "e09c054856f30ded6656ad8a93605b1acc672ab966587dc6819cba7dcbe6a6cd"

  url "https://github.com/mergimg0/pairling-helper/releases/download/v0.4.0/Pairling-#{version}-#{arch}.dmg",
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
