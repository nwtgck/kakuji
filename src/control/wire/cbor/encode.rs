//! Write the existing Serde records directly to one CBOR frame. Control
//! produces only definite lengths, string field names and unit enums.
use serde::Serialize;
use serde::de::value::Error;
use serde::ser::{self, Error as _, Impossible};

pub fn write(output: &mut Vec<u8>, value: &impl Serialize) -> Result<(), Error> {
    value.serialize(&mut Encoder(output))
}

struct Encoder<'a>(&'a mut Vec<u8>);

impl Encoder<'_> {
    fn head(&mut self, major: u8, argument: u64) {
        let prefix = major << 5;
        let (code, len) = match argument {
            0..=23 => return self.0.push(prefix | argument as u8),
            24..=0xff => (24, 1),
            0x100..=0xffff => (25, 2),
            0x10000..=0xffff_ffff => (26, 4),
            _ => (27, 8),
        };
        self.0.push(prefix | code);
        self.0.extend_from_slice(&argument.to_be_bytes()[8 - len..]);
    }

    fn string(&mut self, major: u8, bytes: &[u8]) {
        self.head(major, bytes.len() as u64);
        self.0.extend_from_slice(bytes);
    }
}

macro_rules! widen {
    ($($method:ident($ty:ty) => $target:ident),* $(,)?) => {$(
        fn $method(self, value: $ty) -> Result<(), Error> {
            self.$target(value.into())
        }
    )*};
}

fn unsupported<T>() -> Result<T, Error> {
    Err(Error::custom("Unsupported Control CBOR representation"))
}

impl<'a> ser::Serializer for &'a mut Encoder<'_> {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = Self;
    type SerializeTuple = Impossible<(), Error>;
    type SerializeTupleStruct = Impossible<(), Error>;
    type SerializeTupleVariant = Impossible<(), Error>;
    type SerializeMap = Self;
    type SerializeStruct = Self;
    type SerializeStructVariant = Impossible<(), Error>;

    fn is_human_readable(&self) -> bool {
        false
    }

    widen! {
        serialize_u8(u8) => serialize_u64,
        serialize_u16(u16) => serialize_u64,
        serialize_u32(u32) => serialize_u64,
        serialize_i8(i8) => serialize_i64,
        serialize_i16(i16) => serialize_i64,
        serialize_i32(i32) => serialize_i64,
        serialize_f32(f32) => serialize_f64,
    }

    fn serialize_u64(self, n: u64) -> Result<(), Error> {
        self.head(0, n);
        Ok(())
    }

    fn serialize_i64(self, n: i64) -> Result<(), Error> {
        if n < 0 {
            self.head(1, !n as u64);
        } else {
            self.head(0, n as u64);
        }
        Ok(())
    }

    fn serialize_f64(self, n: f64) -> Result<(), Error> {
        if !n.is_finite() {
            return unsupported();
        }
        self.0.push(0xfb);
        self.0.extend_from_slice(&n.to_be_bytes());
        Ok(())
    }

    fn serialize_bool(self, value: bool) -> Result<(), Error> {
        self.0.push(if value { 0xf5 } else { 0xf4 });
        Ok(())
    }

    fn serialize_unit(self) -> Result<(), Error> {
        self.0.push(0xf6);
        Ok(())
    }

    fn serialize_none(self) -> Result<(), Error> {
        self.serialize_unit()
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), Error> {
        value.serialize(self)
    }

    fn serialize_str(self, value: &str) -> Result<(), Error> {
        self.string(3, value.as_bytes());
        Ok(())
    }

    fn serialize_bytes(self, bytes: &[u8]) -> Result<(), Error> {
        self.string(2, bytes);
        Ok(())
    }

    fn serialize_char(self, value: char) -> Result<(), Error> {
        self.serialize_str(value.encode_utf8(&mut [0; 4]))
    }

    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        name: &'static str,
    ) -> Result<(), Error> {
        self.serialize_str(name)
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self, Error> {
        let Some(len) = len else {
            return unsupported();
        };
        self.head(4, len as u64);
        Ok(self)
    }

    fn serialize_map(self, len: Option<usize>) -> Result<Self, Error> {
        let Some(len) = len else {
            return unsupported();
        };
        self.head(5, len as u64);
        Ok(self)
    }

    fn serialize_struct(self, _: &'static str, len: usize) -> Result<Self, Error> {
        self.serialize_map(Some(len))
    }

    fn serialize_unit_struct(self, _: &'static str) -> Result<(), Error> {
        unsupported()
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: &T,
    ) -> Result<(), Error> {
        unsupported()
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<(), Error> {
        unsupported()
    }
    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Error> {
        unsupported()
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleStruct, Error> {
        unsupported()
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, Error> {
        unsupported()
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, Error> {
        unsupported()
    }
}

impl ser::SerializeSeq for &mut Encoder<'_> {
    type Ok = ();
    type Error = Error;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Error> {
        value.serialize(&mut **self)
    }
    fn end(self) -> Result<(), Error> {
        Ok(())
    }
}

impl ser::SerializeMap for &mut Encoder<'_> {
    type Ok = ();
    type Error = Error;
    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), Error> {
        key.serialize(&mut **self)
    }
    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Error> {
        value.serialize(&mut **self)
    }
    fn end(self) -> Result<(), Error> {
        Ok(())
    }
}

impl ser::SerializeStruct for &mut Encoder<'_> {
    type Ok = ();
    type Error = Error;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        name: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        self.string(3, name.as_bytes());
        value.serialize(&mut **self)
    }
    fn end(self) -> Result<(), Error> {
        Ok(())
    }
}
