class AgentPreflight < Formula
  desc "Offline security checks for AI coding agents and MCP servers"
  homepage "https://github.com/Amirhosseing/agent-preflight"
  version "1.0.0"
  license "MIT"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v1.0.0/agent-preflight_1.0.0_darwin_arm64"
      sha256 "cb696f63660233bee6ea24570c707848687946cf07fd4788fb491e48b0fc782f"
    else
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v1.0.0/agent-preflight_1.0.0_darwin_amd64"
      sha256 "38d042426a18a7efa985fdda4ddaf79b3c88dfd828737a1af33ee40246ca3073"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v1.0.0/agent-preflight_1.0.0_linux_arm64"
      sha256 "becb9015c5d2cf650986cfe07af84dda01c4966d5693fd9d293569d8940dcc75"
    else
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v1.0.0/agent-preflight_1.0.0_linux_amd64"
      sha256 "a704feee82ece11d024b5eccadabb4191c33229457d082e26b5ec415fda84e04"
    end
  end

  def install
    bin.install Dir["agent-preflight_*"].first => "agent-preflight"
  end

  test do
    assert_match "agent-preflight 1.0.0", shell_output("#{bin}/agent-preflight version")
  end
end
