use super::{LinkHostPolicy, LinksHostPolicy, PipeHostPolicy};
use crate::diagnostic::ensure;
use crate::host::HostResult;
use crate::host::policy::NetworkHostPolicy;
use std::path::Path;

impl LinksHostPolicy {
    pub(crate) fn new(
        from: Option<LinkHostPolicy>,
        provide: Option<LinkHostPolicy>,
        network: &NetworkHostPolicy,
    ) -> HostResult<Self> {
        // Test the actual grants as well as CLI conflicts, including any
        // future source of direct access other than a run option.
        ensure!(
            from.is_none() || !network.enabled(),
            "A guest using a network provider cannot use direct host network access"
        );
        ensure!(
            !matches!(
                (&from, &provide),
                (Some(LinkHostPolicy::Stdio), Some(LinkHostPolicy::Stdio))
            ),
            "Only one network link may use stdio:"
        );
        let policy = Self { from, provide };
        let numbers = policy.inherited_numbers();
        for (index, &number) in numbers.iter().enumerate() {
            if let Some(fd) = number {
                ensure!(
                    fd >= 3 && !numbers[..index].contains(&number),
                    "Expected distinct dedicated network descriptors >= 3"
                );
            }
        }
        // A FIFO cannot serve both directions, even across the two links.
        // Detect identical paths here without touching the filesystem. The
        // launcher checks opened handles too, e.g. for hard links and fd:N.
        let [a, b] = named_pipes(policy.upstream());
        let [c, d] = named_pipes(policy.downstream());
        let paths = [a, b, c, d];
        for (index, path) in paths.iter().enumerate() {
            ensure!(
                path.is_none() || !paths[..index].contains(path),
                "Expected a distinct FIFO path for each network pipe"
            );
        }
        Ok(policy)
    }

    pub(crate) fn upstream(&self) -> Option<&LinkHostPolicy> {
        self.from.as_ref()
    }

    pub(crate) fn downstream(&self) -> Option<&LinkHostPolicy> {
        self.provide.as_ref()
    }

    pub(crate) fn uses_stdio(&self) -> bool {
        matches!(self.from, Some(LinkHostPolicy::Stdio))
            || matches!(self.provide, Some(LinkHostPolicy::Stdio))
    }

    pub(in crate::host) fn inherited_numbers(&self) -> [Option<i32>; 4] {
        fn pipe(policy: &PipeHostPolicy) -> Option<i32> {
            match policy {
                PipeHostPolicy::Fd(n) => Some(*n),
                PipeHostPolicy::Path(_) => None,
            }
        }
        fn endpoints(link: Option<&LinkHostPolicy>) -> [Option<i32>; 2] {
            match link {
                Some(LinkHostPolicy::Fd(n)) => [Some(*n), None],
                Some(LinkHostPolicy::RwPair { read, write }) => [pipe(read), pipe(write)],
                Some(LinkHostPolicy::Socket(_) | LinkHostPolicy::Stdio) | None => [None, None],
            }
        }
        let [a, b] = endpoints(self.upstream());
        let [c, d] = endpoints(self.downstream());
        [a, b, c, d]
    }

    pub(in crate::host) fn into_parts(self) -> (Option<LinkHostPolicy>, Option<LinkHostPolicy>) {
        (self.from, self.provide)
    }
}

fn named_pipes(link: Option<&LinkHostPolicy>) -> [Option<&Path>; 2] {
    let Some(LinkHostPolicy::RwPair { read, write }) = link else {
        return [None, None];
    };
    [read, write].map(|pipe_host_policy| match pipe_host_policy {
        PipeHostPolicy::Path(path) => Some(path.strip_prefix(".").unwrap_or(path)),
        PipeHostPolicy::Fd(_) => None,
    })
}
