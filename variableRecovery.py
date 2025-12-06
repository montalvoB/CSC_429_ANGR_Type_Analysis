import angr

proj = angr.Project("./a.out", auto_load_libs=False)
cfg = proj.analyses.CFGEmulated()

print(f"Found {len(cfg.graph.nodes())} nodes.\n")

variable_info = {}
for node in cfg.graph.nodes():
	try:
		block = proj.factory.block(node.addr)
		for insn in block.capstone.insns:
			if 'rbp' in insn.op_str and '-' in insn.op_str:
				op_str = insn.op_str.replace(' - ', ' -')
				parts = insn.op_str.split('rbp -')
				
				if len(parts) > 1:
					offset_str = parts[1].split(']')[0].split(',')[0].strip()

					if offset_str.startswith('0x'):
						offset = int(offset_str, 16)
					else:
						offset = int(offset_str)

					if offset not in variable_info:
						variable_info[offset] = []

					mnemonic = insn.mnemonic
					# Rule 1: byte ptr = 8-bit
					if 'byte ptr' in insn.op_str:
						variable_info[offset].append('8-bit')
					# Rule 2: 32-bit
					if 'dword ptr' in insn.op_str:
						variable_info[offset].append('32-bit')
					# Rule 3: unsigned
					if mnemonic == 'movzx':
						variable_info[offset].append('unsigned')
					# Rule 4: signed
					if mnemonic == 'movsx':
						variable_info[offset].append('signed')
					# Rule 5: integer (most likely signed)
					if mnemonic == 'imul':
						variable_info[offset].append('integer')
					# Rule 6:  unsigned int
					if mnemonic == 'mul':
						variable_info[offset].append('unsigned')
						variable_info[offset].append('integer')
					# Rule 7: boolean
					if mnemonic == 'test' and ', 1' in insn.op_str:
						variable_info[offset].append('bool')
					# Rule 8: likely boolean
					if mnemonic == 'cmp':
						parts = insn.op_str.split(',')
						if len(parts) == 2:
							compare_val = parts[1].strip()
							if compare_val in ['0','1','0x0','0x1']:
								variable_info[offset].append('bool')
					# Rule 9: integer operation
					if mnemonic in ['add', 'sub'] and 'dword ptr' in insn.op_str:
						variable_info[offset].append('integer')
						variable_info[offset].append('signed')
					# Rule 10:
					if mnemonic == 'idiv':
						variable_info[offset].append('signed')
						variable_info[offset].append('integer')
					# Rule 11: 16-bit
					if 'word ptr' in insn.op_str and 'dword' not in insn.op_str and 'qword' not in insn.op_str:
						variable_info[offset].append('16-bit')
					print(f"Found: {insn.mnemonic:10} {insn.op_str:30} -> {offset_str}")
	except Exception as e:
		continue

print(f"\n=== SUMMARY ===")
inferred_types = {}
for offset in sorted(variable_info.keys()):
	evidence = variable_info[offset]

	if 'bool' in evidence:
		type_name = 'bool'
	elif '8-bit' in evidence and 'signed' in evidence:
		type_name = 'char'
	elif '8-bit' in evidence and 'unsigned' in evidence:
		type_name = 'uint8_t'
	elif '8-bit' in evidence:
		type_name = 'uint8_t'
	elif '16-bit' in evidence and 'unsigned' in evidence:
		type_name = 'uint16_t'
	elif '16-bit' in evidence:
		type_name = 'uint16_t'
	elif '32-bit' in evidence and 'signed' in evidence:
		type_name = 'int32_t'
	elif '32-bit' in evidence:
		type_name = 'uint32_t'
	else:
		type_name = 'unknown'
	inferred_types[offset] = type_name
	print(f"Offset {hex(offset)}: {type_name}")
