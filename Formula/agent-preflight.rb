class AgentPreflight < Formula
  desc "Offline security checks for AI coding agents and MCP servers"
  homepage "https://github.com/Amirhosseing/agent-preflight"
  version "0.1.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v0.1.0/agent-preflight_0.1.0_darwin_arm64"
      sha256 "4eb6f3752009e0432995e65d21a464ba368ab7023e141b58bd4b8f00780c0c2b"
    else
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v0.1.0/agent-preflight_0.1.0_darwin_amd64"
      sha256 "035b18894132f791b58da10d49a634b39c8b2b9a0d8af54bbde9c1e8a738bad2"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v0.1.0/agent-preflight_0.1.0_linux_arm64"
      sha256 "0e4990854045a697eed3fcc0048ebe9adcee6727b3706ac194cc0cc110af0204"
    else
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v0.1.0/agent-preflight_0.1.0_linux_amd64"
      sha256 "d982f1fa4889ff496b0a1e19f47cf7591f8b351cde5934ecb9d059e91b7c7a58"
    end
  end

  def install
    bin.install Dir["agent-preflight_0.1.0_*"].first => "agent-preflight"
  end

  test do
    assert_match "agent-preflight 0.1.0", shell_output("#{bin}/agent-preflight version")
  end
end
