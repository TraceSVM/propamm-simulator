use std::collections::HashMap;

use serde::{Deserialize, Serialize};

pub const TRACE_SCHEMA: &str = r#"
TRACE FILE SCHEMA
=================

This JSON file contains a semantic execution trace of a Solana BPF program.
It is structured for efficient querying - read the summary first, then drill
down into specific functions or events as needed.

TOP-LEVEL STRUCTURE:
{
  "_schema": "Description of this file format (this text)",
  "program_id": "Base58 public key of the executed program",
  "execution_summary": {
    "result": "success" | "error",
    "total_compute_units": <number>,
    "total_instructions_executed": <number>,
    "functions_called": ["list", "of", "function", "names"],
    "syscalls_made": ["list", "of", "syscall", "names"],
    "accounts_accessed": [<account_index>, ...]
  },
  "function_index": {
    "<function_name>": {
      "pc": <entry_pc>,
      "call_count": <times_called>,
      "total_instructions": <count>,
      "calls_functions": ["other", "functions"],
      "syscalls": ["syscalls", "used"],
      "memory_regions_accessed": ["Stack", "Input", ...],
      "summary": "Human-readable description of what this function does"
    }
  },
  "control_flow_graph": { ... CFG if enabled ... },
  "dataflow_analysis": { ... dataflow if enabled ... }
}

MEMORY REGIONS:
- Stack: Local variables, function arguments, return addresses
- Heap: Dynamically allocated memory (rare in Solana programs)
- Input: Account data passed to the program (accounts[N].data)
- Rodata: Read-only data, string constants, program constants

COMMON ANALYSIS TASKS:
1. "What accounts does this program read/write?"
   → Check execution_summary.accounts_accessed
   → Search memory_accesses where region="Input"

2. "What does function X do?"
   → Read function_index["X"].summary
   → For details: functions["X"]

3. "What syscalls are made?"
   → execution_summary.syscalls_made for list
   → functions[name].syscalls for details per function
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticTrace {
    #[serde(rename = "_schema")]
    pub schema: String,
    pub program_id: String,

    pub text_section_vaddr: u64,
    pub execution_summary: ExecutionSummary,
    pub function_index: HashMap<String, FunctionIndexEntry>,

    pub functions: HashMap<String, FunctionTrace>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control_flow_graph: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dataflow_analysis: Option<serde_json::Value>,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_accounts: Vec<InputAccountInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InputAccountInfo {
    pub index: usize,

    pub pubkey: String,

    pub owner: String,

    pub data_start: u64,

    pub data_len: u64,

    pub is_duplicate: bool,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplicate_of: Option<usize>,

    pub is_writable: bool,

    pub is_signer: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionTrace {
    pub name: String,
    pub entry_pc: u64,
    pub call_sites: Vec<u64>,
    pub instructions: Vec<serde_json::Value>,
    pub memory_accesses: Vec<serde_json::Value>,
    pub syscalls: Vec<serde_json::Value>,
    pub child_calls: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionSummary {
    pub result: String,
    pub total_compute_units: u64,
    pub total_instructions_executed: u64,
    pub functions_called: Vec<String>,
    pub syscalls_made: Vec<String>,
    pub accounts_accessed: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionIndexEntry {
    pub pc: u64,
    pub call_count: u64,
    pub total_instructions: u64,
    pub calls_functions: Vec<String>,
    pub syscalls: Vec<String>,
    pub memory_regions_accessed: Vec<String>,
    pub summary: String,
}

impl FunctionIndexEntry {
    pub fn generate_summary(&self) -> String {
        let mut parts = Vec::new();

        if self.memory_regions_accessed.contains(&"Input".to_string()) {
            parts.push("accesses account data".to_string());
        }

        if !self.syscalls.is_empty() {
            for syscall in &self.syscalls {
                if syscall.contains("invoke") {
                    parts.push("makes CPI calls".to_string());
                    break;
                }
            }
        }

        if !self.calls_functions.is_empty() {
            parts.push(format!("calls {} functions", self.calls_functions.len()));
        }

        if parts.is_empty() {
            "Internal function".to_string()
        } else if self.pc == 0
            || self
                .calls_functions
                .iter()
                .any(|f| f.contains("entrypoint"))
        {
            format!("Program entry point, {}", parts.join(", "))
        } else {
            parts.join(", ")
        }
    }
}
