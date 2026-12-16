class AgentPreflight < Formula
  desc "Offline security checks for AI coding agents and MCP servers"
  homepage "https://github.com/Amirhosseing/agent-preflight"
  version "0.2.0"
  license "MIT"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v0.2.0/agent-preflight_0.2.0_darwin_arm64"
      sha256 "9cc08af0d90110c4a1c026fa4ab90fc336245c511a04f9f091e86836c40e3357"
    else
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v0.2.0/agent-preflight_0.2.0_darwin_amd64"
      sha256 "f6fe46bf02dc62bce9210c4a76fc28a5396b83b87b8f6c6aa50bdd4e1e86ced4"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v0.2.0/agent-preflight_0.2.0_linux_arm64"
      sha256 "a32c017c4353a6deba6067d0bfcd24c5ae2a8ecaf20afc75507d55148fe42661"
    else
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v0.2.0/agent-preflight_0.2.0_linux_amd64"
      sha256 "d3bf047350a5fee1dee7ccfaec18b55ba871d8a66190f57d340dcf3c45c85c70"
    end
  end

  def install
    bin.install Dir["agent-preflight_*"].first => "agent-preflight"
  end

  test do
    assert_match "agent-preflight 0.2.0", shell_output("#{bin}/agent-preflight version")
  end
end
