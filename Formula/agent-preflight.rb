class AgentPreflight < Formula
  desc "Offline security checks for AI coding agents and MCP servers"
  homepage "https://github.com/Amirhosseing/agent-preflight"
  version "0.3.0"
  license "MIT"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v0.3.0/agent-preflight_0.3.0_darwin_arm64"
      sha256 "b9407d3e3ad90340631e0c6759254648f0dc602a4c0cd79ae1377d852890abcd"
    else
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v0.3.0/agent-preflight_0.3.0_darwin_amd64"
      sha256 "d4c939918fdcee15c4ce871b504e465f4201d815dabec59b57ee4bf9f41bcd33"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v0.3.0/agent-preflight_0.3.0_linux_arm64"
      sha256 "f5c564c34fa1f3c7802ae863148a9d3053cd2d0dc452a077f51d4d281a97f80b"
    else
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v0.3.0/agent-preflight_0.3.0_linux_amd64"
      sha256 "886859c83bea36a8f4baa38fbf896c1f94e5adc5e2d6c4eb3647ddee8af36493"
    end
  end

  def install
    bin.install Dir["agent-preflight_*"].first => "agent-preflight"
  end

  test do
    assert_match "agent-preflight 0.3.0", shell_output("#{bin}/agent-preflight version")
  end
end
