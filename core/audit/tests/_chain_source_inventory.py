"""Physical source/current inventory for controlled tool-chain unit fixtures."""
import hashlib
from pathlib import Path


def _bind_chain_inventory(config, file_path: str):
    """Use the real bounded inventory producer; never forge a source owner."""
    from core.inventory import build_inventory

    root = Path(config.target_path)
    source = root / file_path
    assert source.is_file() and not source.is_symlink()
    out = Path(config.out_dir) if config.out_dir is not None else root / "owned-inventory"
    inventory = build_inventory(str(root), str(out), parallel=False, scope=[file_path])
    entry, = [row for row in inventory["files"] if row["path"] == file_path]
    assert entry["sha256"] == hashlib.sha256(source.read_bytes()).hexdigest()
    config.inventory = inventory
    return config
