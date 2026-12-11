use std::collections::VecDeque;

/// Case-insensitive (ASCII) Aho-Corasick multi-pattern automaton.
/// Matches all registered patterns over an input slice in strict linear O(n + matches) time.
#[derive(Debug, Clone)]
pub struct AhoAutomaton {
    nodes: Vec<Node>,
    pattern_count: usize,
}

#[derive(Debug, Clone)]
struct Node {
    next: [u32; 256],
    fail: u32,
    outputs: Vec<usize>,
}

impl Node {
    fn new() -> Self {
        Self {
            next: [0; 256],
            fail: 0,
            outputs: Vec::new(),
        }
    }
}

impl AhoAutomaton {
    pub fn empty() -> Self {
        Self {
            nodes: vec![Node::new()],
            pattern_count: 0,
        }
    }

    pub fn build(patterns: &[Vec<u8>]) -> Self {
        let mut nodes = vec![Node::new()];
        let mut has_child0 = [false; 256];

        for (pat_id, pat) in patterns.iter().enumerate() {
            if pat.is_empty() {
                continue;
            }
            let mut cur = 0usize;
            for &raw_b in pat {
                let b = raw_b.to_ascii_lowercase() as usize;
                let nxt = if cur == 0 {
                    if !has_child0[b] {
                        let idx = nodes.len() as u32;
                        nodes.push(Node::new());
                        nodes[0].next[b] = idx;
                        has_child0[b] = true;
                        idx
                    } else {
                        nodes[0].next[b]
                    }
                } else if nodes[cur].next[b] == 0 {
                    let idx = nodes.len() as u32;
                    nodes.push(Node::new());
                    nodes[cur].next[b] = idx;
                    idx
                } else {
                    nodes[cur].next[b]
                };
                cur = nxt as usize;
            }
            nodes[cur].outputs.push(pat_id);
        }

        // Construct BFS failure links and merge dictionary outputs along fail chains.
        let mut queue = VecDeque::new();
        for b in 0..256 {
            if has_child0[b] {
                let child = nodes[0].next[b];
                nodes[child as usize].fail = 0;
                queue.push_back(child);
            }
        }

        while let Some(state) = queue.pop_front() {
            let s_idx = state as usize;
            for b in 0..256 {
                let target = nodes[s_idx].next[b];
                if target == 0 {
                    // Skip unused transitions at non-root states by precomputing goto?
                    // Keeping explicit fail fallback keeps node transitions sparse or dense:
                    // precompute dense DFA goto for O(1) per-byte scanning!
                    let fail_state = nodes[s_idx].fail as usize;
                    nodes[s_idx].next[b] = nodes[fail_state].next[b];
                } else {
                    let t_idx = target as usize;
                    let fail_state = nodes[s_idx].fail as usize;
                    let fail_target = nodes[fail_state].next[b];
                    nodes[t_idx].fail = fail_target;
                    let inherited = nodes[fail_target as usize].outputs.clone();
                    for pat_id in inherited {
                        if !nodes[t_idx].outputs.contains(&pat_id) {
                            nodes[t_idx].outputs.push(pat_id);
                        }
                    }
                    queue.push_back(target);
                }
            }
        }

        Self {
            nodes,
            pattern_count: patterns.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.pattern_count == 0
    }

    /// Scan `haystack` in O(haystack.len()) and mark matched pattern IDs in `matched`.
    pub fn scan_into(&self, haystack: &[u8], matched: &mut [bool]) {
        if self.pattern_count == 0 || haystack.is_empty() {
            return;
        }
        let mut state = 0usize;
        for &raw_b in haystack {
            let b = raw_b.to_ascii_lowercase() as usize;
            state = self.nodes[state].next[b] as usize;
            for &pat_id in &self.nodes[state].outputs {
                if let Some(slot) = matched.get_mut(pat_id) {
                    *slot = true;
                }
            }
        }
    }
}
