use std::collections::{HashMap, HashSet};

use serde_json::Value;

use super::types::{
    ExecutionSummary, FunctionIndexEntry, FunctionTrace, InputAccountInfo, SemanticTrace,
    TRACE_SCHEMA,
};

pub fn transform_trace(raw_trace: &Value) -> SemanticTrace {
    let program_id = raw_trace
        .get("program_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let text_section_vaddr = raw_trace
        .get("text_section_vaddr")
        .and_then(|v| v.as_u64())
        .unwrap_or(0x100000000);

    let total_compute_units = raw_trace
        .get("total_compute_units")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    let result_status = raw_trace
        .get("result")
        .and_then(|v| v.get("status"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_lowercase())
        .unwrap_or_else(|| "unknown".to_string());

    let execution_tree = raw_trace.get("execution_tree").and_then(|v| v.as_array());

    let mut function_index: HashMap<String, FunctionIndexEntry> = HashMap::new();
    let mut functions: HashMap<String, FunctionTrace> = HashMap::new();
    let mut all_functions: Vec<String> = Vec::new();
    let mut all_syscalls: HashSet<String> = HashSet::new();
    let mut total_instructions: u64 = 0;
    let mut accounts_accessed: HashSet<u64> = HashSet::new();

    if let Some(frames) = execution_tree {
        for frame in frames {
            process_frame(
                frame,
                &mut function_index,
                &mut functions,
                &mut all_functions,
                &mut all_syscalls,
                &mut total_instructions,
                &mut accounts_accessed,
                None,
            );
        }
    }

    for entry in function_index.values_mut() {
        entry.summary = entry.generate_summary();
    }

    all_functions.sort();
    all_functions.dedup();
    let mut syscalls_vec: Vec<String> = all_syscalls.into_iter().collect();
    syscalls_vec.sort();
    let mut accounts_vec: Vec<u64> = accounts_accessed.into_iter().collect();
    accounts_vec.sort();

    let execution_summary = ExecutionSummary {
        result: result_status,
        total_compute_units,
        total_instructions_executed: total_instructions,
        functions_called: all_functions,
        syscalls_made: syscalls_vec,
        accounts_accessed: accounts_vec,
    };

    let control_flow_graph = raw_trace.get("control_flow_graph").cloned();

    let dataflow_analysis = raw_trace.get("dataflow").cloned();

    SemanticTrace {
        schema: TRACE_SCHEMA.to_string(),
        program_id,
        text_section_vaddr,
        execution_summary,
        function_index,
        functions,
        control_flow_graph,
        dataflow_analysis,
        input_accounts: raw_trace
            .get("input_accounts")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|a| {
                        Some(InputAccountInfo {
                            index: a.get("index")?.as_u64()? as usize,
                            pubkey: a.get("pubkey")?.as_str()?.to_string(),
                            owner: a.get("owner")?.as_str()?.to_string(),
                            data_start: a.get("vm_data_addr")?.as_u64()?,
                            data_len: a.get("data_len")?.as_u64()?,
                            is_duplicate: a.get("is_duplicate")?.as_bool()?,
                            duplicate_of: None,
                            is_writable: a
                                .get("is_writable")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false),
                            is_signer: a
                                .get("is_signer")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default(),
    }
}

fn process_frame(
    frame: &Value,
    function_index: &mut HashMap<String, FunctionIndexEntry>,
    functions: &mut HashMap<String, FunctionTrace>,
    all_functions: &mut Vec<String>,
    all_syscalls: &mut HashSet<String>,
    total_instructions: &mut u64,
    accounts_accessed: &mut HashSet<u64>,
    call_site_pc: Option<u64>,
) {
    let symbol_name = frame
        .get("symbol_name")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();

    let start_pc = frame.get("start_pc").and_then(|v| v.as_u64()).unwrap_or(0);

    all_functions.push(symbol_name.clone());

    let events = frame.get("events").and_then(|v| v.as_array());
    let mut instruction_count: u64 = 0;
    let mut memory_regions: HashSet<String> = HashSet::new();
    let mut frame_syscalls: HashSet<String> = HashSet::new();

    let mut instructions: Vec<Value> = Vec::new();
    let mut memory_accesses: Vec<Value> = Vec::new();
    let mut syscall_events: Vec<Value> = Vec::new();

    if let Some(events_arr) = events {
        for event in events_arr {
            let event_type = event.get("type").and_then(|v| v.as_str()).unwrap_or("");

            match event_type {
                "Instruction" => {
                    instruction_count += 1;
                    *total_instructions += 1;
                    instructions.push(event.clone());

                    if let Some(mnemonic) = event.get("mnemonic").and_then(|v| v.as_str()) {
                        if let Some(syscall) = extract_syscall_name(mnemonic) {
                            frame_syscalls.insert(syscall.clone());
                            all_syscalls.insert(syscall);
                        }
                    }
                }
                "MemoryAccess" => {
                    memory_accesses.push(event.clone());
                    if let Some(region) = event.get("region").and_then(|v| v.as_str()) {
                        memory_regions.insert(region.to_string());

                        if region == "Input" {
                            accounts_accessed.insert(0);
                        }
                    }
                }
                "Syscall" => {
                    syscall_events.push(event.clone());
                    if let Some(name) = event.get("name").and_then(|v| v.as_str()) {
                        frame_syscalls.insert(name.to_string());
                        all_syscalls.insert(name.to_string());
                    }
                }
                _ => {}
            }
        }
    }

    let sub_calls = frame.get("sub_calls").and_then(|v| v.as_array());
    let mut called_functions: Vec<String> = Vec::new();

    if let Some(calls) = sub_calls {
        for sub_frame in calls {
            if let Some(sub_name) = sub_frame.get("symbol_name").and_then(|v| v.as_str()) {
                called_functions.push(sub_name.to_string());
            } else {
                if let Some(sub_pc) = sub_frame.get("start_pc").and_then(|v| v.as_u64()) {
                    called_functions.push(format!("sub_{:x}", sub_pc));
                }
            }

            let sub_call_site = sub_frame.get("start_pc").and_then(|v| v.as_u64());

            process_frame(
                sub_frame,
                function_index,
                functions,
                all_functions,
                all_syscalls,
                total_instructions,
                accounts_accessed,
                sub_call_site,
            );
        }
    }

    called_functions.sort();
    called_functions.dedup();

    let mut memory_vec: Vec<String> = memory_regions.into_iter().collect();
    memory_vec.sort();

    let mut syscalls_vec: Vec<String> = frame_syscalls.into_iter().collect();
    syscalls_vec.sort();

    let entry = function_index
        .entry(symbol_name.clone())
        .or_insert_with(|| FunctionIndexEntry {
            pc: start_pc,
            call_count: 0,
            total_instructions: 0,
            calls_functions: Vec::new(),
            syscalls: Vec::new(),
            memory_regions_accessed: Vec::new(),
            summary: String::new(),
        });

    entry.call_count += 1;
    entry.total_instructions += instruction_count;

    for func in &called_functions {
        if !entry.calls_functions.contains(func) {
            entry.calls_functions.push(func.clone());
        }
    }

    for syscall in &syscalls_vec {
        if !entry.syscalls.contains(syscall) {
            entry.syscalls.push(syscall.clone());
        }
    }

    for region in &memory_vec {
        if !entry.memory_regions_accessed.contains(region) {
            entry.memory_regions_accessed.push(region.clone());
        }
    }

    let func_trace = functions
        .entry(symbol_name.clone())
        .or_insert_with(|| FunctionTrace {
            name: symbol_name.clone(),
            entry_pc: start_pc,
            call_sites: Vec::new(),
            instructions: Vec::new(),
            memory_accesses: Vec::new(),
            syscalls: Vec::new(),
            child_calls: Vec::new(),
        });

    if let Some(cs) = call_site_pc {
        if !func_trace.call_sites.contains(&cs) {
            func_trace.call_sites.push(cs);
        }
    }

    func_trace
        .instructions
        .extend(instructions.into_iter().map(|mut inst| {
            resolve_jump_target(&mut inst);
            inst
        }));
    func_trace.memory_accesses.extend(memory_accesses);
    func_trace.syscalls.extend(syscall_events);

    for child in called_functions {
        if !func_trace.child_calls.contains(&child) {
            func_trace.child_calls.push(child);
        }
    }
}

fn resolve_jump_target(inst: &mut Value) {
    let mnemonic = match inst.get("mnemonic").and_then(|v| v.as_str()) {
        Some(m) if m.contains("[invalid]") => m.to_string(),
        _ => return,
    };

    if !mnemonic.starts_with('j') {
        return;
    }

    let target = inst
        .get("register_changes")
        .and_then(|v| v.as_array())
        .and_then(|changes| {
            changes.iter().find_map(|c| {
                if c.get("register").and_then(|r| r.as_u64()) == Some(11) {
                    c.get("value_after").and_then(|v| v.as_u64())
                } else {
                    None
                }
            })
        });

    if let Some(target_pc) = target {
        let new_mnemonic = mnemonic.replace("[invalid]", &format!("pc:{}", target_pc));
        inst["mnemonic"] = Value::String(new_mnemonic);
        inst["branch_target"] = Value::Number(target_pc.into());
    }
}

fn extract_syscall_name(mnemonic: &str) -> Option<String> {
    if mnemonic.contains("sol_") {
        if let Some(start) = mnemonic.find("sol_") {
            let rest = &mnemonic[start..];

            let end = rest.find(' ').unwrap_or(rest.len());
            return Some(rest[..end].to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn test_transform_basic_trace() {
        let raw = json!({
            "program_id": "TestProgram11111111111111111111111111111111",
            "text_section_vaddr": 0x100000120u64,
            "total_compute_units": 1000,
            "result": {"status": "Success", "return_value": 0},
            "execution_tree": [{
                "symbol_name": "entrypoint",
                "start_pc": 100,
                "depth": 0,
                "events": [
                    {"type": "Instruction", "pc": 100, "mnemonic": "mov64 r1, r2"},
                    {"type": "MemoryAccess", "region": "Input", "action": "Load"}
                ],
                "sub_calls": [],
                "frame_compute_units": 500
            }],
            "dataflow": {"definitions": {}, "uses": {}},
            "control_flow_graph": {"basic_blocks": {}}
        });

        let semantic = transform_trace(&raw);

        assert_eq!(
            semantic.program_id,
            "TestProgram11111111111111111111111111111111"
        );
        assert_eq!(semantic.text_section_vaddr, 0x100000120);
        assert_eq!(semantic.execution_summary.total_compute_units, 1000);
        assert_eq!(semantic.execution_summary.result, "success");
        assert!(semantic.function_index.contains_key("entrypoint"));
        assert!(semantic.functions.contains_key("entrypoint"));
        assert!(semantic.dataflow_analysis.is_some());
    }
}
