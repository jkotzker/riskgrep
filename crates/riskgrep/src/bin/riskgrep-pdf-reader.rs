//! Reads the text of one PDF document for the program installed beside it,
//! which starts it when needed (see `riskgrep_core::pdf`).

#[global_allocator]
static HEAP: riskgrep_core::pdf::helper::Heap = riskgrep_core::pdf::helper::Heap;

fn main() {
    riskgrep_core::pdf::helper::main()
}
