/// Resource-wide budgets that keep untrusted Lua input from exhausting the scanner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScanLimits {
    pub max_file_bytes: usize,
    pub max_delimiter_nesting: usize,
    pub max_concat_operators: usize,
}

impl ScanLimits {
    pub const DEFAULT_MAX_FILE_BYTES: usize = 1024 * 1024;
    pub const DEFAULT_MAX_DELIMITER_NESTING: usize = 512;
    pub const DEFAULT_MAX_CONCAT_OPERATORS: usize = 512;
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: Self::DEFAULT_MAX_FILE_BYTES,
            max_delimiter_nesting: Self::DEFAULT_MAX_DELIMITER_NESTING,
            max_concat_operators: Self::DEFAULT_MAX_CONCAT_OPERATORS,
        }
    }
}
