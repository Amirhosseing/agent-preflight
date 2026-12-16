class AgentPreflight < Formula
  desc "Offline security checks for AI coding agents and MCP servers"
  homepage "https://github.com/Amirhosseing/agent-preflight"
  version "0.1.1"
  license "MIT"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v0.1.1/agent-preflight_0.1.1_darwin_arm64"
      sha256 "082496ca2ffa0b3ca67153be9af9b933c5c4364ed5ab032f0030d0905e162541"
    else
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v0.1.1/agent-preflight_0.1.1_darwin_amd64"
      sha256 "1f762655f7dcf8da92ae0020d748674c2be03b97718d0f1e65ec811171b77176"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v0.1.1/agent-preflight_0.1.1_linux_arm64"
      sha256 "34cfa5d1790bf2a24429b2fd720bdb13c07f7d112e2711fc0c2ac1441ed3289a"
    else
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v0.1.1/agent-preflight_0.1.1_linux_amd64"
      sha256 "50e06af262b4881593e4c1dd4b5bca814286a624bb7ca12d828a14b3781bf29d"
    end
  end

  def install
    bin.install Dir["agent-preflight_*"].first => "agent-preflight"
  end

  test do
    assert_match "agent-preflight 0.1.1", shell_output("#{bin}/agent-preflight version")
  end
end
