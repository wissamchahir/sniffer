#[cfg(test)]
mod tests;

pub(crate) fn descendants(root: u32, pairs: &[(u32, u32)]) -> Vec<u32> {
    let mut found = vec![root];
    let mut index = 0;
    while let Some(&parent) = found.get(index) {
        for &(process, parent_of_process) in pairs {
            if parent_of_process == parent && process != parent && !found.contains(&process) {
                found.push(process);
            }
        }
        index = index.saturating_add(1);
    }
    found
}
