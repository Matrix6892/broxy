//! Preserve legacy wire operations unless the caller requested a new view.
use super::{Command, IpcRequest, Options, OsString, PathBuf, SliceFormat, parse_range, text};
use broxy_logzoom::{
    ByteBudget, Context, FactKey, FactLimit, FactQuery, FieldName, LineRange, LogView, ViewFormat,
};
use std::num::NonZeroUsize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFactsArgs {
    pub socket: Option<PathBuf>,
    pub handle: String,
    pub query: FactQuery,
}

impl Options {
    fn number(&mut self, key: &str) -> Result<Option<usize>, String> {
        self.string(key)?
            .map(|s| s.parse())
            .transpose()
            .map_err(|_| format!("invalid {key}"))
    }

    fn context_opt(&mut self) -> Result<Option<usize>, String> {
        match (self.number("-C")?, self.number("--context")?) {
            (Some(_), Some(_)) => Err("duplicate --context".into()),
            (short, long) => Ok(short.or(long)),
        }
    }

    fn grep_command(
        &mut self,
        socket: Option<PathBuf>,
        handle: String,
        pattern: String,
        budget: Option<ByteBudget>,
    ) -> Result<Command, String> {
        let max_matches = self.number("--limit")?.unwrap_or(50);
        let context = self.context_opt()?;
        let from = self.number("--from")?;
        let format = self.slice_format();
        if context.is_none() && budget.is_none() && from.is_none() {
            return Ok(Command::LogGrep {
                socket,
                handle,
                pattern,
                max_matches,
                format,
            });
        }
        let output = match format {
            SliceFormat::Raw => ViewFormat::Raw,
            SliceFormat::Numbered => ViewFormat::Numbered(match budget {
                Some(value) => value,
                None => ByteBudget::try_from(16 * 1024)?,
            }),
        };
        let view = LogView::Grep {
            pattern,
            max_matches,
            output,
            context: Context::try_from(context.unwrap_or(0))?,
            from: NonZeroUsize::new(from.unwrap_or(1)).ok_or("--from must be positive")?,
        };
        Ok(Command::Ipc {
            socket,
            request: IpcRequest::LogView { handle, view },
        })
    }

    fn facts_command(
        &mut self,
        socket: Option<PathBuf>,
        handle: String,
        raw_key: String,
        budget: Option<ByteBudget>,
    ) -> Result<Command, String> {
        let key = FactKey::try_from(raw_key)?;
        let fields = self
            .strings("--field")?
            .into_iter()
            .map(FieldName::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        let limit = self
            .number("--limit")?
            .map(FactLimit::try_from)
            .transpose()?;
        let from = self
            .number("--from")?
            .map(|n| NonZeroUsize::new(n).ok_or("--from must be positive"))
            .transpose()?;
        let context = self
            .context_opt()?
            .map(Context::try_from)
            .transpose()?;
        let query = FactQuery::try_new(key, fields, limit, from, context, budget)?;
        Ok(Command::LogFacts(LogFactsArgs {
            socket,
            handle,
            query,
        }))
    }

    pub(super) fn log_command(
        mut self,
        name: &str,
        socket: Option<PathBuf>,
        words: &[OsString],
    ) -> Result<Option<Command>, String> {
        let budget = self
            .number("--max-bytes")?
            .map(ByteBudget::try_from)
            .transpose()?;
        let format = self.slice_format();
        if format == SliceFormat::Raw && budget.is_some() {
            return Err("choose --raw or --max-bytes".into());
        }
        let request = match (name, words) {
            ("log slice", [handle, range]) => {
                let (start, end) = parse_range(&text(range)?)?;
                let handle = text(handle)?;
                match (format, budget) {
                    (SliceFormat::Raw, _) => IpcRequest::LogSliceRaw { handle, start, end },
                    (SliceFormat::Numbered, None) => IpcRequest::LogSlice { handle, start, end },
                    (SliceFormat::Numbered, Some(budget)) => IpcRequest::LogView {
                        handle,
                        view: LogView::Slice {
                            lines: LineRange::try_from((start, end))?,
                            budget,
                        },
                    },
                }
            }
            ("log grep", [handle, pattern]) => {
                return self
                    .grep_command(socket, text(handle)?, text(pattern)?, budget)
                    .map(Some);
            }
            ("log facts", [handle, key]) => {
                return self
                    .facts_command(socket, text(handle)?, text(key)?, budget)
                    .map(Some);
            }
            ("log triage", [handle]) => IpcRequest::LogTriage {
                handle: text(handle)?,
            },
            _ => return Ok(None),
        };
        Ok(Some(Command::Ipc { socket, request }))
    }
}
