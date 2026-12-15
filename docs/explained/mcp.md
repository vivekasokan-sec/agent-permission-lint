# What is MCP?

## Beginner explanation

MCP is the Model Context Protocol. It is the way an agent host (the app you type into) starts a tool server. The host reads a small JSON, YAML, or TOML file. That file says which program to run, which arguments to pass, and which token to put in the environment.

`mcpServers` is the object most hosts use. VS Code's older file uses `servers` instead. The name you pick, such as `filesystem`, is a label. `command` and `args` are the process.

## A simple example

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.7.1", "${workspaceFolder}"]
    }
  }
}
```

The last argument is the only directory the server should see.

## Why it matters

The model can call that process. If the argument is `/`, the process can read and write the whole disk, subject to the operating-system user. This linter reads that argument. It does not start `npx`.

Back to the [README](../../README.md).
