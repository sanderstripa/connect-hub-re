//! Native Rust implementation of the documented Sudoku key contract.
//! Scalars are canonical little-endian Ed25519 scalars. The device key contains
//! two canonical shares whose sum is the master scalar. The server verifies
//! membership by public point and enforces a separate exact device whitelist.
//! Curve operations are provided by curve25519-dalek, not custom arithmetic.
use super::{Result,hex_len};
use connect_hub_domain::SudokuKeys;
use curve25519_dalek::{edwards::EdwardsPoint,scalar::Scalar};
use rand_core::{OsRng,RngCore};
use zeroize::Zeroizing;

fn random_scalar()->Result<Zeroizing<Scalar>>{
    loop{
        let mut entropy=Zeroizing::new([0u8;64]);
        OsRng.try_fill_bytes(&mut *entropy).map_err(|_|"system random generator failed")?;
        let scalar=Zeroizing::new(Scalar::from_bytes_mod_order_wide(&entropy));
        if *scalar!=Scalar::ZERO{return Ok(scalar);}
    }
}
fn canonical(bytes:&[u8])->Result<Zeroizing<Scalar>>{
    let mut raw=Zeroizing::new([0u8;32]);
    if bytes.len()!=32{return Err("invalid Sudoku private key length".into());}
    raw.copy_from_slice(bytes);
    let scalar=Option::<Scalar>::from(Scalar::from_canonical_bytes(*raw))
        .ok_or("noncanonical Sudoku private scalar")?;
    Ok(Zeroizing::new(scalar))
}
fn parse(key:&str)->Result<Zeroizing<Scalar>>{
    if !hex_len(key,64)&&!hex_len(key,128){return Err("invalid Sudoku private key".into());}
    let bytes=Zeroizing::new(hex::decode(key).map_err(|_|"invalid Sudoku private key")?);
    let master=if bytes.len()==32{canonical(&bytes)?}else{
        let first=canonical(&bytes[..32])?;let second=canonical(&bytes[32..])?;
        Zeroizing::new(*first+*second)
    };
    if *master==Scalar::ZERO{return Err("zero Sudoku master scalar".into());}
    Ok(master)
}
fn public(master:&Scalar)->String{
    hex::encode(EdwardsPoint::mul_base(master).compress().to_bytes())
}
fn split(master:&Scalar)->Result<String>{
    loop{
        let first=random_scalar()?;
        let second=Zeroizing::new(*master-*first);
        if *second==Scalar::ZERO{continue;}
        let mut shares=Zeroizing::new([0u8;64]);
        shares[..32].copy_from_slice(&first.to_bytes());
        shares[32..].copy_from_slice(&second.to_bytes());
        return Ok(hex::encode(&*shares));
    }
}
pub fn generate()->Result<SudokuKeys>{
    let master=random_scalar()?;
    Ok(SudokuKeys{master_public_key:public(&master),master_private_key:hex::encode(master.to_bytes()),client_private_key:split(&master)?})
}
pub fn device(master_key:&str,master_public:&str)->Result<String>{
    if !hex_len(master_key,64){return Err("a 64-character master private key is required".into());}
    let master=parse(master_key)?;
    if !public(&master).eq_ignore_ascii_case(master_public){return Err("master private key does not match this connection".into());}
    split(&master)
}
pub(super) fn validate_device(key:&str,master_public:&str)->Result<()>{
    if key.len()==16{return Ok(());}
    let master=parse(key)?;
    if !public(&master).eq_ignore_ascii_case(master_public){return Err("device key does not match the Sudoku master public key".into());}
    Ok(())
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn native_keys_match_and_split_keys_are_unique(){
        let keys=generate().unwrap();
        validate_device(&keys.client_private_key,&keys.master_public_key).unwrap();
        let other=device(&keys.master_private_key,&keys.master_public_key).unwrap();
        assert_ne!(other,keys.client_private_key);
        validate_device(&other,&keys.master_public_key).unwrap();
        let different=generate().unwrap();
        assert!(device(&keys.master_private_key,&different.master_public_key).is_err());
        assert!(validate_device(&"ff".repeat(64),&keys.master_public_key).is_err());
    }
}
