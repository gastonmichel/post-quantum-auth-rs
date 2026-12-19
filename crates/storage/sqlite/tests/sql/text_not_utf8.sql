-- Gives a TEXT value that is not UTF-8 as the column `text` (STO-3).
-- Parameters: none.
SELECT CAST(X'FF' AS TEXT) AS "text"
