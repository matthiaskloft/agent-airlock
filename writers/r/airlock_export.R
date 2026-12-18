# Reference writer for the export file (docs/formats.md, section 2). Base R only.
#
# A project sources this file and writes its results through these functions. The value
# functions (airlock_estimate, airlock_n, airlock_count, airlock_label) make only the one allowed
# spelling of each value and stop with an error for input they cannot spell, so such a mistake
# shows up where the file is written. airlock_cell and airlock_write check names, kinds,
# printable ASCII and duplicates, and require counts to come from airlock_count; they do not
# check any other value against its kind: a cell built by hand (say kind "n" with value "7") is
# written as given, and the gate refuses the file. The gate always checks the file again; this
# writer is not a substitute for it.
#
#   source("airlock_export.R")
#   cells <- list(
#     airlock_cell("model", "slope", "estimate", "estimate", airlock_estimate(b, 4)),
#     airlock_cell("model", "all", "n", "n", airlock_n(nrow(d), 10)),
#     airlock_cell("model", "all", "label", "label", airlock_label("Linear model"))
#   )
#   airlock_write(cells, "export.tsv")
#
# The digits and bases passed here must be the values of the project's configuration file.
# n: airlock_n(x, base) gives the nearest multiple of base, halves rounded up, and stops on a
# number that is not whole.
# Counts: airlock_count(x, mask_below, base) gives the word masked for 1 to mask_below - 1,
# 0 for 0, and for mask_below and above the nearest multiple of base (half up); base 1 gives the
# exact count. mask_below must be a multiple of base. Run times are reported as estimates.
#
# This file is ASCII only on purpose.

.airlock_stop <- function(...) {
  stop("airlock: ", ..., call. = FALSE)
}

# Codes (bytes) of the characters a string is made of.
.airlock_codes <- function(x) {
  as.integer(charToRaw(x))
}

.AIRLOCK_ALNUM <- c(48:57, 65:90, 97:122)
.AIRLOCK_NAME_REST <- c(.AIRLOCK_ALNUM, 95L, 46L, 45L)          # _ . -
.AIRLOCK_LABEL_REST <- c(.AIRLOCK_ALNUM, 95L, 46L, 32L, 58L, 45L) # _ . space : -

.airlock_string <- function(x, what) {
  if (!is.character(x) || length(x) != 1L || is.na(x)) {
    .airlock_stop(what, " must be one character string")
  }
  x
}

.airlock_whole <- function(x, what, low, high = Inf) {
  if (!is.numeric(x) || length(x) != 1L || is.na(x) || !is.finite(x) ||
        x != floor(x) || x < low || x > high) {
    .airlock_stop(what, " must be a whole number from ", low, if (is.finite(high)) paste(" to", high))
  }
  as.numeric(x)
}

.airlock_name_ok <- function(x) {
  codes <- .airlock_codes(x)
  n <- length(codes)
  n >= 1L && n <= 64L && codes[1L] %in% .AIRLOCK_ALNUM && all(codes %in% .AIRLOCK_NAME_REST)
}

# One allowed spelling of an estimate: NA, or scientific notation with `digits` significant
# digits and a two-digit exponent. Zero is 0.000e+00, never with a minus sign.
airlock_estimate <- function(x, digits) {
  digits <- .airlock_whole(digits, "digits", 1, 8)
  if (length(x) != 1L) {
    .airlock_stop("an estimate must be one value")
  }
  if (is.logical(x) && is.na(x)) {
    return("NA")
  }
  if (!is.numeric(x)) {
    .airlock_stop("an estimate must be a number")
  }
  if (is.nan(x)) {
    .airlock_stop("an estimate is NaN")
  }
  if (is.na(x)) {
    return("NA")
  }
  if (!is.finite(x)) {
    .airlock_stop("an estimate is infinite")
  }
  x <- as.numeric(x)
  if (x == 0) {
    # also negative zero
    return(paste0("0", if (digits > 1) paste0(".", strrep("0", digits - 1)) else "", "e+00"))
  }
  text <- sprintf(paste0("%.", digits - 1, "e"), x)
  parts <- strsplit(text, "e", fixed = TRUE)[[1L]]
  # The exponent is read back and written again, so that platforms which print three
  # exponent digits give the same text. A value may round up to the next power of ten here.
  exponent <- as.integer(parts[2L])
  if (length(parts) != 2L || is.na(exponent) || abs(exponent) > 99L) {
    .airlock_stop("an estimate does not fit a two-digit exponent")
  }
  sign <- if (exponent < 0L) "-" else "+"
  sprintf("%se%s%02d", parts[1L], sign, abs(exponent))
}

.airlock_multiple <- function(x, base, what) {
  base <- .airlock_whole(base, "base", 1)
  if (length(x) != 1L || !is.numeric(x) || is.na(x) || !is.finite(x)) {
    .airlock_stop(what, " must be one finite number")
  }
  if (x < 0) {
    .airlock_stop(what, " must not be negative")
  }
  if (x != floor(x)) {
    .airlock_stop(what, " must be a whole number")
  }
  # Half up, as in airlock_count (round() in R rounds halves to even).
  rounded <- floor(as.numeric(x) / base + 0.5) * base
  if (rounded > 999999999) {
    .airlock_stop(what, " has more than nine digits")
  }
  # Never scientific notation: 100000, not 1e+05.
  sprintf("%.0f", rounded)
}

airlock_n <- function(x, base) {
  .airlock_multiple(x, base, "n")
}

airlock_label <- function(x) {
  x <- .airlock_string(x, "a label")
  codes <- .airlock_codes(x)
  n <- length(codes)
  ok <- n >= 1L && n <= 64L && codes[1L] %in% .AIRLOCK_ALNUM &&
    all(codes %in% .AIRLOCK_LABEL_REST) &&
    codes[n] != 32L &&
    !any(codes[-n] == 32L & codes[-1L] == 32L)
  if (!ok) {
    .airlock_stop("label is not allowed")
  }
  x
}

airlock_count <- function(x, mask_below, base) {
  mask_below <- .airlock_whole(mask_below, "mask_below", 1)
  base <- .airlock_whole(base, "base", 1)
  if (mask_below %% base != 0) {
    .airlock_stop("mask_below must be a multiple of base")
  }
  if (length(x) != 1L || !is.numeric(x) || is.na(x) || !is.finite(x)) {
    .airlock_stop("a count must be one finite number")
  }
  if (x != floor(x) || x < 0 || x > 999999999) {
    .airlock_stop("a count must be a whole number from 0 to 999999999")
  }
  if (x >= 1 && x < mask_below) {
    return(structure("masked", class = "airlock_count"))
  }
  # Half up. Since mask_below is a multiple of base, a count at or above mask_below never
  # rounds below it, and a masked count is never rounded up into a number.
  rounded <- floor(as.numeric(x) / base + 0.5) * base
  if (rounded > 999999999) {
    .airlock_stop("a count has more than nine digits after rounding")
  }
  structure(sprintf("%.0f", rounded), class = "airlock_count")
}

# `value` is the text made by one of the functions above, for the same `kind`. A count must
# come from airlock_count, which knows mask_below and base.
airlock_cell <- function(table, row, column, kind, value) {
  .airlock_cell(table, row, column, kind, value, FALSE)
}

.airlock_cell <- function(table, row, column, kind, value, made_here) {
  for (part in list(table = table, row = row, column = column)) {
    part <- .airlock_string(part, "table, row and column")
    if (!.airlock_name_ok(part)) {
      .airlock_stop("table, row or column name is not allowed")
    }
  }
  kind <- .airlock_string(kind, "kind")
  if (!(kind %in% c("count", "n", "estimate", "label"))) {
    .airlock_stop("kind is not allowed")
  }
  if (identical(kind, "count")) {
    # The cell does not know mask_below or base, so only a value made by airlock_count is accepted.
    if (!made_here && !inherits(value, "airlock_count")) {
      .airlock_stop("a count value must be made with airlock_count")
    }
    value <- unclass(value)
  }
  value <- .airlock_string(value, "value")
  codes <- .airlock_codes(value)
  if (length(codes) < 1L || any(codes < 32L | codes > 126L)) {
    .airlock_stop("value is not printable ASCII")
  }
  structure(
    list(table = table, row = row, column = column, kind = kind, value = value),
    class = "airlock_cell"
  )
}

# Writes the header and one line per cell. Bytes are written as they are: a binary connection,
# LF line ends and ASCII on every platform (a text connection writes CRLF on Windows, which the
# gate refuses). Nothing is written if any cell is wrong.
airlock_write <- function(cells, path) {
  path <- .airlock_string(path, "path")
  if (!is.list(cells) || length(cells) < 1L) {
    .airlock_stop("no cells")
  }
  # Vectors of known length and one hashed duplicate check: linear in the number of cells.
  keys <- character(length(cells))
  lines <- character(length(cells) + 1L)
  lines[1L] <- "table\trow\tcolumn\tkind\tvalue"
  for (i in seq_along(cells)) {
    cell <- cells[[i]]
    if (!inherits(cell, "airlock_cell")) {
      .airlock_stop("a cell must be made with airlock_cell")
    }
    cell <- .airlock_cell(cell$table, cell$row, cell$column, cell$kind, cell$value, TRUE)
    keys[i] <- paste(cell$table, cell$row, cell$column, sep = "\t")
    lines[i + 1L] <- paste(keys[i], cell$kind, cell$value, sep = "\t")
  }
  if (anyDuplicated(keys) > 0L) {
    .airlock_stop("two cells have the same table, row and column")
  }
  bytes <- charToRaw(paste0(paste(lines, collapse = "\n"), "\n"))
  codes <- as.integer(bytes)
  if (any(codes != 9L & codes != 10L & (codes < 32L | codes > 126L))) {
    .airlock_stop("the file would hold bytes that are not allowed")
  }
  connection <- file(path, open = "wb")
  on.exit(close(connection))
  writeBin(bytes, connection)
  invisible(path)
}
