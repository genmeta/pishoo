impl super::Pool {
    pub(in crate::sandbox) fn exchanges(&self) -> i64 {
        self.slots.0.lock().unwrap().values().sum()
    }
}
