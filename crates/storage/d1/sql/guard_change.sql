-- A guard of a batch: the statement before this one must change one row (STO-3). The function
-- changes() does not count the rows of a cascade. json_extract gives an error for a path that
-- does not start with $, and the text of the error has the path. Then D1 rolls the batch back.
-- Parameters: ? the mark of the guard.
SELECT json_extract('{}', iif(changes() = 1, '$', ?)) AS guard
