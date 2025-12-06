import os
import re
import json
import solcx
from pathlib import Path
from typing import Optional, Dict, List, Set, Tuple

DEFAULT_SOLC_VERSION = "0.8.20"
PROJECT_ROOT = Path(__file__).resolve().parents[1]
NODE_MODULES_DIR = PROJECT_ROOT / "node_modules"
_SOLC_VERSION_CACHE: Dict[Path, str] = {}


def _version_str_to_tuple(version: str) -> Tuple[int, int, int]:
    parts = version.split(".")
    while len(parts) < 3:
        parts.append("0")
    return tuple(int(part) for part in parts[:3])


def _tuple_to_version(version_tuple: Tuple[int, int, int]) -> str:
    return f"{version_tuple[0]}.{version_tuple[1]}.{version_tuple[2]}"


def _caret_upper_bound(version_tuple: Tuple[int, int, int]) -> Tuple[int, int, int]:
    major, minor, patch = version_tuple
    if major > 0:
        return (major + 1, 0, 0)
    if minor > 0:
        return (major, minor + 1, 0)
    return (major, minor, patch + 1)


def _parse_pragma_to_constraints(pragma_expr: str) -> List[Tuple[str, Tuple[int, int, int]]]:
    constraints: List[Tuple[str, Tuple[int, int, int]]] = []
    for op, version in re.findall(r"(\^|>=|<=|>|<|==|=)?\s*(\d+\.\d+\.\d+)", pragma_expr):
        version_tuple = _version_str_to_tuple(version)
        if op == "^":
            constraints.append((">=", version_tuple))
            constraints.append(("<", _caret_upper_bound(version_tuple)))
        elif op in ("", "=", "=="):
            constraints.append((">=", version_tuple))
            constraints.append(("<=", version_tuple))
        else:
            constraints.append((op, version_tuple))
    return constraints


def _version_satisfies_constraints(version_tuple: Tuple[int, int, int],
                                   constraints: List[Tuple[str, Tuple[int, int, int]]]) -> bool:
    for op, bound in constraints:
        if op == ">=":
            if version_tuple < bound:
                return False
        elif op == ">":
            if version_tuple <= bound:
                return False
        elif op == "<=":
            if version_tuple > bound:
                return False
        elif op == "<":
            if version_tuple >= bound:
                return False
        elif op == "==":
            if version_tuple != bound:
                return False
        else:
            raise ValueError(f"Unsupported operator in pragma: {op}")
    return True


def _resolve_import_path(import_path: str, base_dir: Path) -> Optional[Path]:
    import_path = import_path.strip().strip("\"").strip("'")

    candidate_paths: List[Path] = []
    if import_path.startswith("@"):
        candidate_paths.append((NODE_MODULES_DIR / import_path).resolve())
    if import_path.startswith("./") or import_path.startswith("../"):
        candidate_paths.append((base_dir / import_path).resolve())
    else:
        candidate_paths.append((base_dir / import_path).resolve())
        candidate_paths.append((PROJECT_ROOT / import_path).resolve())

    tried: Set[Path] = set()
    for candidate in candidate_paths:
        if candidate in tried:
            continue
        tried.add(candidate)

        if candidate.is_dir():
            continue

        if candidate.suffix == "":
            with_suffix = candidate.with_suffix(".sol")
            if with_suffix.exists():
                return with_suffix

        if candidate.exists():
            return candidate

    return None


def _collect_pragma_specs(contract_path: Path, visited: Optional[Set[Path]] = None) -> List[str]:
    if visited is None:
        visited = set()

    contract_path = contract_path.resolve()
    if contract_path in visited:
        return []
    visited.add(contract_path)

    if not contract_path.exists():
        raise FileNotFoundError(f"Không tìm thấy file hợp đồng tại: {contract_path}")

    with open(contract_path, "r", encoding="utf-8") as source_file:
        content = source_file.read()

    specs: List[str] = []
    specs.extend(match.strip() for match in re.findall(r"pragma\s+solidity\s+([^;]+);", content))

    for import_match in re.findall(r"import\s+(?:[^;]*?)['\"]([^'\"]+)['\"];", content):
        resolved_path = _resolve_import_path(import_match, contract_path.parent)
        if resolved_path:
            specs.extend(_collect_pragma_specs(resolved_path, visited))

    return specs


def _gather_available_versions() -> List[str]:
    versions: Set[str] = set()

    try:
        versions.update(str(v) for v in solcx.get_installed_solc_versions())
    except Exception:
        pass

    try:
        versions.update(str(v) for v in solcx.get_installable_solc_versions())
    except Exception:
        pass

    if not versions:
        versions.add(DEFAULT_SOLC_VERSION)

    return sorted(versions, key=_version_str_to_tuple)

# (hàm get_solc_version_from_pragma và setup_solc_version giữ nguyên)
def get_solc_version_from_pragma(contract_path_str: str) -> str:
    contract_path = Path(contract_path_str).resolve()

    if contract_path in _SOLC_VERSION_CACHE:
        return _SOLC_VERSION_CACHE[contract_path]

    specs = _collect_pragma_specs(contract_path)

    if not specs:
        print(f"⚠️ Không tìm thấy pragma trong file, dùng mặc định {DEFAULT_SOLC_VERSION}")
        _SOLC_VERSION_CACHE[contract_path] = DEFAULT_SOLC_VERSION
        return DEFAULT_SOLC_VERSION

    constraints: List[Tuple[str, Tuple[int, int, int]]] = []
    for spec in specs:
        parsed_constraints = _parse_pragma_to_constraints(spec)
        if not parsed_constraints:
            print(f"⚠️ Không thể trích xuất phiên bản cụ thể từ pragma '{spec}', bỏ qua")
        constraints.extend(parsed_constraints)

    if not constraints:
        print(f"⚠️ Không tìm thấy ràng buộc hợp lệ, dùng mặc định {DEFAULT_SOLC_VERSION}")
        _SOLC_VERSION_CACHE[contract_path] = DEFAULT_SOLC_VERSION
        return DEFAULT_SOLC_VERSION

    try:
        installed_versions = sorted(
            (str(v) for v in solcx.get_installed_solc_versions()),
            key=_version_str_to_tuple
        )
    except Exception:
        installed_versions = []

    candidate_version: Optional[str] = None

    for version in reversed(installed_versions):
        if _version_satisfies_constraints(_version_str_to_tuple(version), constraints):
            candidate_version = version
            break

    if candidate_version is None:
        for version in reversed(_gather_available_versions()):
            if _version_satisfies_constraints(_version_str_to_tuple(version), constraints):
                candidate_version = version
                break

    if candidate_version is None:
        print(f"⚠️ Không tìm thấy phiên bản solc phù hợp, dùng mặc định {DEFAULT_SOLC_VERSION}")
        candidate_version = DEFAULT_SOLC_VERSION

    _SOLC_VERSION_CACHE[contract_path] = candidate_version
    return candidate_version

def setup_solc_version(contract_path_str: str) -> str:
    # ... (giữ nguyên)
    contract_path = Path(contract_path_str).resolve()
    solc_version = get_solc_version_from_pragma(contract_path_str)
    print(f"[+] Detected Solidity version: {solc_version}")

    try:
        installed_versions = [str(v) for v in solcx.get_installed_solc_versions()]
    except Exception as e:
        print(f"    [!] Lỗi khi lấy danh sách solc đã cài: {e}. Thử cài đặt...")
        installed_versions = []

    if solc_version not in installed_versions:
        print(f"[+] Installing solc {solc_version} ...")
        try:
            solcx.install_solc(solc_version)
        except Exception as e:
            print(f"    [!] ❌ Lỗi khi cài solc {solc_version}: {e}")
            print(f"    [!] Sẽ thử phiên bản mặc định '{DEFAULT_SOLC_VERSION}'...")
            solc_version = DEFAULT_SOLC_VERSION  # Fallback
            if DEFAULT_SOLC_VERSION not in installed_versions:
                try:
                    solcx.install_solc(DEFAULT_SOLC_VERSION)
                except Exception as e_fb:
                    print(f"    [!] ❌ Lỗi khi cài đặt phiên bản fallback '{DEFAULT_SOLC_VERSION}': {e_fb}")
                    raise Exception("Không thể cài đặt bất kỳ phiên bản solc nào.")
            _SOLC_VERSION_CACHE[contract_path] = solc_version
    
    print(f"[*] Switching active compiler to: {solc_version}")
    solcx.set_solc_version(solc_version)
    return solc_version


def compile_contract_for_evm(contract_path_str):
    """
    Biên dịch hợp đồng để lấy ABI và Bytecode.
    Hàm này giờ sẽ nhận biết phiên bản solc.
    """
    
    solc_version = setup_solc_version(contract_path_str)
    
    project_root = PROJECT_ROOT
    contract_path = Path(contract_path_str).resolve()
    node_modules = NODE_MODULES_DIR
    oz_path_obj = node_modules / "@openzeppelin"
    
    if not oz_path_obj.exists():
        raise FileNotFoundError(f"Không tìm thấy OpenZeppelin tại: {oz_path_obj}")

    # Choose a base path that covers both the project root and the target contract
    candidate_paths = [contract_path.parent, project_root]
    common_base_str = os.path.commonpath([str(p) for p in candidate_paths])
    base_path = Path(common_base_str).resolve()

    try:
        source_key = str(contract_path.relative_to(base_path)).replace("\\", "/")
    except ValueError:
        # Fallback: place the file next to the base path by using its name only
        base_path = contract_path.parent
        source_key = contract_path.name

    # Gather allow paths: project root, contract directory, and any node_modules we can find
    allow_path_candidates: Set[Path] = {
        base_path.resolve(),
        project_root.resolve(),
        contract_path.parent.resolve(),
    }

    if node_modules.exists():
        allow_path_candidates.add(node_modules.resolve())

    # Walk up from contract directory to root to pick local node_modules (if any)
    for ancestor in contract_path.parents:
        potential_nm = ancestor / "node_modules"
        if potential_nm.exists():
            allow_path_candidates.add(potential_nm.resolve())

    allow_paths_list = sorted({str(path.resolve()).replace("\\", "/") for path in allow_path_candidates})
    allow_paths_str = ",".join(allow_paths_list)

    # Use an absolute remapping target to avoid depending on base_path
    remappings_list = []
    if oz_path_obj.exists():
        try:
            remap_target = str(oz_path_obj.resolve().relative_to(base_path)).replace("\\", "/")
        except ValueError:
            remap_target = str(oz_path_obj.resolve()).replace("\\", "/")

        if not remap_target.endswith('/'):
            remap_target += '/'
        remappings_list.append(f"@openzeppelin/={remap_target}")
    
    print(f"[+] Compiling {contract_path.name} ...")
    print(f"[+] Using remappings: {remappings_list}")

    bytecode = None
    abi = None
    contract_name = None
    compiled = None

    main_contract_name_by_file = Path(contract_path).stem

    try:
        # ===== FIX 2: Phân biệt phiên bản compiler =====
        version_parts = [int(v) for v in solc_version.split('.')]
        use_standard_json = version_parts[0] > 0 or version_parts[1] >= 5 # 0.5.0 trở lên

        if use_standard_json:
            print(f"[*] Using modern 'compile_standard' for solc {solc_version}...")
            print(f"[+] Base path: {base_path}")
            print(f"[+] Source key: {source_key}")
            compiled = solcx.compile_standard(
                {
                    "language": "Solidity",
                    "sources": {
                        source_key: {
                            "urls": [source_key]
                        }
                    },
                    "settings": {
                        "optimizer": {"enabled": True, "runs": 200},
                        "outputSelection": {
                            "*": {
                                "*": ["abi", "evm.bytecode", "evm.deployedBytecode"]
                            }
                        },
                        "remappings": remappings_list
                    }
                },
                base_path=str(base_path).replace("\\", "/"),
                allow_paths=allow_paths_str,
                solc_version=solc_version
            )
            
            # Trích xuất từ Standard JSON
            contracts_data = compiled.get('contracts', {}).get(source_key, {})
            if not contracts_data:
                # Thử tìm trong key khác nếu relative_path_str không đúng
                all_files_data = compiled.get('contracts', {})
                if all_files_data:
                    contracts_data = list(all_files_data.values())[0]

            print(f"[DEBUG] Contracts in file: {list(contracts_data.keys())}")
            # ===== SỬA LỖI LOGIC Ở ĐÂY =====
            target_data = contracts_data.get(main_contract_name_by_file)
            
            if target_data:
                # 1. Tìm thấy contract khớp tên file
                print(f"    [+] Found main contract by filename: '{main_contract_name_by_file}'")
                contract_name = main_contract_name_by_file
                bytecode_obj = target_data.get('evm', {}).get('bytecode', {})
                bytecode = bytecode_obj.get('object', '')
                abi = target_data.get('abi', [])
            else:
                # 2. Không tìm thấy, dùng logic cũ (lấy cái đầu tiên có bytecode)
                print(f"    [!] Could not match filename. Using first available contract...")
                for name, data in contracts_data.items():
                    contract_name = name
                    bytecode_obj = data.get('evm', {}).get('bytecode', {})
                    bytecode = bytecode_obj.get('object', '')
                    abi = data.get('abi', [])
                    if bytecode:
                        break 
            # ===============================
        
        else:
            # Phiên bản cũ (ví dụ: 0.4.x)
            print(f"[*] Using legacy 'compile_files' for solc {solc_version}...")
            
            # Chuyển remappings sang dict
            remappings_dict = {}
            for remap in remappings_list:
                key, value = remap.split('=', 1)
                remappings_dict[key] = value

            # compile_files cần đường dẫn đầy đủ
            compiled = solcx.compile_files(
                [str(contract_path)],
                solc_version=solc_version,
                import_remappings=remappings_dict,
                allow_paths=allow_paths_list,
                output_values=["abi", "bin"] # Yêu cầu abi và bin (bytecode)
            )
            
# ===== SỬA LỖI LOGIC Ở ĐÂY =====
            # 1. Ưu tiên tìm key khớp tên file
            target_key = f"{str(contract_path)}:{main_contract_name_by_file}"
            
            if target_key not in compiled:
                # 2. Không tìm thấy, dùng logic cũ (tìm cái đầu tiên)
                print(f"    [!] Could not match filename key. Using first available key...")
                for key in compiled.keys():
                    if key.startswith(str(contract_path)):
                        target_key = key
                        break
            
            if not target_key:
                raise Exception(f"Không tìm thấy output biên dịch cho {contract_path.name}")
            # ===============================

            print(f"[DEBUG] Found legacy contract key: {target_key}")
            contract_data = compiled[target_key]
            contract_name = target_key.split(':')[-1]
            bytecode = contract_data['bin'] # 0.4.x dùng 'bin'
            abi = contract_data['abi']

        # ===============================================

        print("[+] ✅ Compilation successful")
        
        if not bytecode:
            print("[!] ❌ No bytecode found in compilation output")
            raise Exception("No bytecode after compilation; aborting deploy")
        
        print(f"[+] Found contract: {contract_name}")
        print(f"[+] Bytecode length: {len(bytecode)} chars")
        print(f"[+] ABI functions: {len(abi)}")
        # print("[ABI]")
        # print(json.dumps(abi, indent=4))
        with open("abi.json", "w") as f:
            json.dump(abi, f, indent=4)
        print("[+] ABI saved to abi.json")
        
        if not bytecode.startswith('0x'):
            bytecode = '0x' + bytecode
        
        return {
            'contract_name': contract_name,
            'bytecode': bytecode,
            'abi': abi
        }

    except solcx.exceptions.SolcError as e:
        print("[!] ❌ Compilation failed!")
        print("---- SOLC STDOUT ----")
        print(getattr(e, "stdout", "(no stdout)"))
        print("---- SOLC STDERR ----")
        print(getattr(e, "stderr", "(no stderr)"))
        raise