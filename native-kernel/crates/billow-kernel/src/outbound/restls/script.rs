use std::sync::Arc;

use rand::Rng;

const DEFAULT_SCRIPT: &str = "250?100<1,350~100<1,600~100,300~200,300~100";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Step {
    length: u16,
    range: u16,
    pub(super) respond: Option<u8>,
}

impl Step {
    pub(super) fn length(self) -> usize {
        usize::from(self.length)
            + if self.range == 0 {
                0
            } else {
                usize::from(rand::thread_rng().gen_range(0..self.range))
            }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Script(Arc<[Step]>);

impl Script {
    pub(crate) fn parse(input: &str) -> Result<Self, &'static str> {
        let input = if input.is_empty() {
            DEFAULT_SCRIPT
        } else {
            input
        };
        let tokens = input.replace(' ', "");
        let mut steps = Vec::new();
        for line in tokens.split(',').filter(|line| !line.is_empty()) {
            let (sizes, response) = match line.split_once('<') {
                Some((sizes, response)) => (
                    sizes,
                    Some(
                        response
                            .parse::<u8>()
                            .ok()
                            .filter(|n| *n < 255)
                            .ok_or("response count must be between 0 and 254")?,
                    ),
                ),
                None => (line, None),
            };
            let (length, range, once) = match sizes.split_once(['?', '~']) {
                Some((start, end)) => (size(start)?, size(end)?, sizes.contains('?')),
                None => (size(sizes)?, 0, false),
            };
            if u32::from(length) + u32::from(range) > 32_768 {
                return Err("record size plus range exceeds 32768");
            }
            let mut step = Step {
                length,
                range,
                respond: response,
            };
            if once {
                step.length = step.length() as u16;
                step.range = 0;
            }
            steps.push(step);
        }
        Ok(Self(steps.into()))
    }

    pub(super) fn step(&self, counter: u64) -> Option<Step> {
        self.0.get(usize::try_from(counter).ok()?).copied()
    }
}

fn size(raw: &str) -> Result<u16, &'static str> {
    raw.parse::<u16>()
        .ok()
        .filter(|n| *n < 32_768)
        .ok_or("record size must be between 0 and 32767")
}
