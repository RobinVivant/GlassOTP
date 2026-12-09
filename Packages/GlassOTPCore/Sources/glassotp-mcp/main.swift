import Darwin
import GlassOTPAgentKit

// Entry point of `glassotp-mcp`, embedded in GlassOTP.app/Contents/MacOS.
// See AgentCLI for the commands.
let status = await AgentCLI.main(arguments: Array(CommandLine.arguments.dropFirst()))
exit(status)
